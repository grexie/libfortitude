import test from "node:test";
import assert from "node:assert/strict";
import {
  advisoryPoolAddressForChain,
  bugBountyProxyAddressForChain,
  bytesToHex,
  canonicalizeFip4Type,
  daoTreasuryAddressForChain,
  decodeAbiParam,
  decodeResult,
  decodeTag40Base36,
  decodeTag40Base36Unchecked,
  defaultGenesisHash,
  deriveTag40,
  encodeAbiParam,
  encodeCall,
  encodeFrc20Allowance,
  encodeFrc20Approve,
  encodeFrc20BalanceOf,
  encodeFrc20OnReceived,
  encodeFrc20Transfer,
  encodeFrc20TransferAndCall,
  encodeFrc20TransferFrom,
  encodeTag40Base36,
  encodeTestnetFaucetDrip,
  fip4Selector,
  fip4SelectorHex,
  formatTag40,
  FortitudeRpcClient,
  FRC1155_INTERFACE_ID,
  FRC1155_PUSH_INTERFACE_ID,
  FRC1155_RECEIVER_INTERFACE_ID,
  FRC135_ALIAS_REGISTRY_INTERFACE_ID,
  FRC20_INTERFACE_ID,
  FRC20_PUSH_INTERFACE_ID,
  FRC20_RECEIVER_INTERFACE_ID,
  FRC2634_SCOPED_PERMIT_INTERFACE_ID,
  FRC4626_INTERFACE_ID,
  FRC721_INTERFACE_ID,
  FRC721_PUSH_INTERFACE_ID,
  FRC721_RECEIVER_INTERFACE_ID,
  frc20BalanceStorageKeyHex,
  getWalletShieldedContractTag40,
  grexieAuthorityRegistryAddressForChain,
  hexToBytes,
  initFortZk,
  investorPoolAddressForChain,
  liquidityPoolAddressForChain,
  MARANAIA_ALLOCATIONS_ROOT,
  MARANAIA_GENESIS_HASH,
  parseTag40Input,
  TAG40_BASE36_LEN,
  TAG40_BYTE_LEN,
  TAG40_DOMAIN_SEP,
  TAG40_PREFIX,
  TAG40_STR_LEN,
  TAG40_ZERO,
  TAG40_ZERO_BASE36,
  tag40Checksum,
  u256le,
  verifyTag40,
  verifyTag40NonZero,
  WebAuthnPrfWallet,
} from "../src/index.js";

test("[v0.9.4 tag40] Verified cross-language Rust/TS test vectors and treasury contract parity", () => {
  assert.equal(new TextDecoder().decode(TAG40_DOMAIN_SEP), "fort:tag40:v1:");
  assert.equal(TAG40_PREFIX, "ft1");
  assert.equal(TAG40_BASE36_LEN, 62);
  assert.equal(TAG40_STR_LEN, 65);
  assert.equal(TAG40_BYTE_LEN, 40);

  // Maranaia Chain 4314 v0.9.5 final canonical genesis hash & allocations_root
  assert.equal(
    MARANAIA_GENESIS_HASH,
    "0xc75bd28546165c461e1d2d49f44cfd314a4e84cbd72f27852d20c3012bd5f5c7"
  );
  assert.equal(
    bytesToHex(defaultGenesisHash(4314)),
    "c75bd28546165c461e1d2d49f44cfd314a4e84cbd72f27852d20c3012bd5f5c7"
  );
  assert.equal(
    MARANAIA_ALLOCATIONS_ROOT,
    "0x4f415fce0b83400ea5f98136779969e00de39e0bc4a63133177c9ebaf0995dc8"
  );

  // Deterministic treasury/pool addresses match the vector contracts byte-for-byte
  assert.equal(
    daoTreasuryAddressForChain(4314),
    "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h"
  );
  assert.equal(
    advisoryPoolAddressForChain(4314),
    "fort1gwf3n5e83anvjfshezm6emh8lvye54acydph3plw5q08v8q6gasqzww66g"
  );
  assert.equal(
    investorPoolAddressForChain(4314),
    "fort12gnftuytx3x4ktqynkrmavq7chvpa3jpe7ceqwc0lssvcyre5d0s5arcxu"
  );
  assert.equal(
    advisoryPoolAddressForChain(4134),
    "fort1cv77rm0pape4vwwkzjusz9mxdk2hkmkgjzvaxzgqnrj2y8543pgs4l68x3"
  );
  assert.equal(
    investorPoolAddressForChain(4134),
    "fort1ayt4g8ulcshgwjjwnm8r6az9ztjk5tsv8py2aaqz3967zk2j29us8rdghv"
  );
  assert.equal(
    liquidityPoolAddressForChain(4134),
    "fort1tmu5mxja8grslgllewr44qfrep3jqdjmyzx64q7y4cpvrua24jtq4yvspe"
  );
  assert.equal(
    liquidityPoolAddressForChain(4314),
    "fort1dna0l5eg33frxtcvzlmwfxhju9qlwz55rj25a78pd4fseq9mwlmqtxfjgh"
  );
  assert.equal(
    grexieAuthorityRegistryAddressForChain(4134),
    "fort12wvfpwlpfy7xt8cq4444jwk3y0xj4k5s208mrdm4hyl5a6rj7qqsdjjz5c"
  );
  assert.equal(
    grexieAuthorityRegistryAddressForChain(4314),
    "fort19x42eyx3wuur2sk8p5a32h8dzxva76k5nstjylprpz8jlnam8fwsqm2jm8"
  );
  assert.equal(
    bugBountyProxyAddressForChain(4134),
    "fort1ja9y5gvgepeukplu5p9s2lwfag47m57u9erugzt69tzsswwcjtjq5a5g96"
  );
  assert.equal(
    bugBountyProxyAddressForChain(4314),
    "fort14u9kp22prsuqd2q6vrau5dpfpvd4du896ypn5rccmsuq9dezds5seykwre"
  );

  const vectors = [
    {
      label: "4314 DAO",
      chainId: 4314,
      contract: "fort1y58r73t770q4scmjg5mr68p0gdes5qm9xvm8nwxk8cdfu7a6w4eq7a4f3h",
      rawHex: "39a81709cb75a268b8fd282e9135b814657c1a797672483130e9ef31e8595e7a",
      expectedBase36: "ft15ledawwp179ydqloi8l1nprfk57qidevxc26saraespm0die6yt0z32cn04b9l",
      expectedHex: "39a81709cb75a268b8fd282e9135b814657c1a797672483130e9ef31e8595e7ad9d8400bae880e09",
    },
    {
      label: "4314 Advisory",
      chainId: 4314,
      contract: "fort1gwf3n5e83anvjfshezm6emh8lvye54acydph3plw5q08v8q6gasqzww66g",
      rawHex: "789deb4f44f66363ffd4063cee76172af8a68f46cdf672572172db42616ca93b",
      expectedBase36: "ft1bpbohigc6fh1t8wd9njfrlaao6lpcky4k1w04xnlsmymqbb3pup75k0j7swsse",
    },
    {
      label: "4314 Investor",
      chainId: 4314,
      contract: "fort12gnftuytx3x4ktqynkrmavq7chvpa3jpe7ceqwc0lssvcyre5d0s5arcxu",
      rawHex: "6d252a3eae68c666ef4e0d242d326b4720c9da6554ca5f5caa881863d151513a",
      expectedBase36: "ft1al93qwhnh1bds8r2crxpxftq9h9lr4twirbslp6rp8t1z05wi4y338yk7ij8hc",
    },
    {
      label: "4134 Advisory",
      chainId: 4134,
      contract: "fort1cv77rm0pape4vwwkzjusz9mxdk2hkmkgjzvaxzgqnrj2y8543pgs4l68x3",
      rawHex: "fe1c5e06d433180f7d0bf256a7754673c6db415831550d73e53035188b27c012",
      expectedBase36: "ft1onmnv9pehkvlny9h9iwp5nupbz35w4er24tdrznd68tdctcvxmznqkot08pl0l",
    },
    {
      label: "4134 Investor",
      chainId: 4134,
      contract: "fort1ayt4g8ulcshgwjjwnm8r6az9ztjk5tsv8py2aaqz3967zk2j29us8rdghv",
      rawHex: "9f2ee95591c8bb5c1ed234218de94939cc9dd756eb7e3f4e480395417cd1df2e",
      expectedBase36: "ft1fg1fpxwz4vue8wjhqoyyp5yogr5u0qb3a1wdtek2srp562qm149u4xupevoc21",
    },
    {
      label: "4134 FIP-119 Liquidity Pool",
      chainId: 4134,
      contract: "fort1tmu5mxja8grslgllewr44qfrep3jqdjmyzx64q7y4cpvrua24jtq4yvspe",
      rawHex: "32faa023c0b5c879834ccb397402be00e643a4733155231d908b2e1d6559603f",
      expectedBase36: "ft14y2nm15gv4mzs959juyrus1k0bx5zqghc2mvjdn6odrx50a91pcd0qmc7s2ern",
    },
    {
      label: "4314 FIP-119 Liquidity Pool",
      chainId: 4314,
      contract: "fort1dna0l5eg33frxtcvzlmwfxhju9qlwz55rj25a78pd4fseq9mwlmqtxfjgh",
      rawHex: "2ca6906989cba724f9c85a0ff5cd555d02e2bb12fbc0a957c286632a1b29d82a",
      expectedBase36: "ft14byuwcpn8011ul4hgp8ri52iy5pujfy2z1ls9mkge3t14n8hp5sw28619uaoqf",
    },
    {
      label: "4134 FIP-120 GrexieAuthorityRegistryProxy",
      chainId: 4134,
      contract: "fort12wvfpwlpfy7xt8cq4444jwk3y0xj4k5s208mrdm4hyl5a6rj7qqsdjjz5c",
      rawHex: "ef0bc75b695131307485651725d75c5f505c29494da62e07763e547c12867434",
      expectedHex: "ef0bc75b695131307485651725d75c5f505c29494da62e07763e547c12867434b96d0a3171e15787",
      expectedBase36: "ft1n70919q2snfmds9anlcsc33a8h27b1qd9yt9tbgi0za0wl0z01daygx82nb0qv",
    },
    {
      label: "4314 FIP-120 GrexieAuthorityRegistryProxy",
      chainId: 4314,
      contract: "fort19x42eyx3wuur2sk8p5a32h8dzxva76k5nstjylprpz8jlnam8fwsqm2jm8",
      rawHex: "5ae2ff79da29912cb11872782f0caa197726b96d83d0976ed0f99e3144a2801d",
      expectedHex: "5ae2ff79da29912cb11872782f0caa197726b96d83d0976ed0f99e3144a2801d097010a1b748dce6",
      expectedBase36: "ft18th3315iq8tqro4u1bzxyt9jholc4qrvxt1zvtstivvzdwu4ygzvu1rkah5aee",
    },
    {
      label: "4134 FIP-120 FortitudeBugBountyProxy",
      chainId: 4134,
      contract: "fort1ja9y5gvgepeukplu5p9s2lwfag47m57u9erugzt69tzsswwcjtjq5a5g96",
      rawHex: "af48ce4473ad06239c6b02006091ed5952c7f843c5db0b165bc9f8696e222241",
      expectedHex: "af48ce4473ad06239c6b02006091ed5952c7f843c5db0b165bc9f8696e2222417f107b9c5a0c870e",
      expectedBase36: "ft1h0a659928no772m1z9c7wyo37emfcm9wk6v7ccvu5suk8erqw6175hins6cgzy",
    },
    {
      label: "4314 FIP-120 FortitudeBugBountyProxy",
      chainId: 4314,
      contract: "fort14u9kp22prsuqd2q6vrau5dpfpvd4du896ypn5rccmsuq9dezds5seykwre",
      rawHex: "025d8f53ca7740736be7c87d340a80382ad8187e0359595fd365e47c2f5b273d",
      expectedHex: "025d8f53ca7740736be7c87d340a80382ad8187e0359595fd365e47c2f5b273d92d498dc502a9347",
      expectedBase36: "ft1089gjumo4scg6wt80kjdsog6k2kragsfyefj4p784b9y0tn20b450arjrntbnr",
    },
  ];

  for (const v of vectors) {
    const raw = hexToBytes(v.rawHex);
    const derived = deriveTag40(raw, v.chainId, v.contract);
    assert.equal(derived.length, 40, `${v.label} byte length`);
    assert.deepEqual(derived.slice(0, 32), raw, `${v.label} raw prefix`);
    assert.deepEqual(
      derived.slice(32, 40),
      tag40Checksum(v.chainId, v.contract, raw),
      `${v.label} checksum`
    );
    if (v.expectedHex) {
      assert.equal(bytesToHex(derived), v.expectedHex, `${v.label} exact 40B hex`);
    }

    const b36 = encodeTag40Base36(derived);
    assert.equal(b36.length, 65, `${v.label} string length`);
    assert.equal(b36, v.expectedBase36, `${v.label} Base36 vector`);
    assert.equal(formatTag40(raw, v.chainId, v.contract), v.expectedBase36);

    // Verification & case-insensitive decode
    assert.equal(verifyTag40(derived, v.chainId, v.contract), true);
    assert.equal(verifyTag40NonZero(derived, v.chainId, v.contract), true);
    assert.equal(verifyTag40(b36, v.chainId, v.contract), true);
    assert.deepEqual(decodeTag40Base36(b36, v.chainId, v.contract), derived);
    assert.deepEqual(decodeTag40Base36(b36.toUpperCase(), v.chainId, v.contract), derived);

    // parseTag40Input accepts Base36, uppercase Base36, 80-char hex (with/without 0x), and Uint8Array(40)
    assert.deepEqual(parseTag40Input(b36, v.chainId, v.contract), derived);
    assert.deepEqual(parseTag40Input(b36.toUpperCase(), v.chainId, v.contract), derived);
    assert.deepEqual(parseTag40Input(bytesToHex(derived), v.chainId, v.contract), derived);
    assert.deepEqual(parseTag40Input("0x" + bytesToHex(derived), v.chainId, v.contract), derived);
    assert.deepEqual(parseTag40Input(derived, v.chainId, v.contract), derived);

    // Wrong chain MUST fail
    const otherChain = v.chainId === 4314 ? 4134 : 4314;
    assert.equal(verifyTag40(derived, otherChain, v.contract), false);
    assert.throws(() => decodeTag40Base36(b36, otherChain, v.contract), /checksum mismatch/);
    assert.throws(() => parseTag40Input(derived, otherChain, v.contract), /checksum mismatch/);
  }

  // Wrong contract on same chain MUST fail
  const advB36 = vectors[1].expectedBase36;
  const invContract = vectors[2].contract;
  assert.equal(verifyTag40(advB36, 4314, invContract), false);
  assert.throws(() => decodeTag40Base36(advB36, 4314, invContract), /checksum mismatch/);
  assert.throws(() => parseTag40Input(advB36, 4314, invContract), /checksum mismatch/);
});

test("[v0.9.4 tag40] Zero sentinel, malformed zero rejection, Base36 boundaries, and single-char flip rejection", () => {
  const contract = "fort1gwf3n5e83anvjfshezm6emh8lvye54acydph3plw5q08v8q6gasqzww66g";

  // Canonical zero sentinel [0; 40] -> "ft1" + "0".repeat(62)
  const zero = deriveTag40(new Uint8Array(32), 4314, contract);
  assert.deepEqual(zero, TAG40_ZERO);
  assert.equal(encodeTag40Base36(zero), TAG40_ZERO_BASE36);
  assert.equal(TAG40_ZERO_BASE36, "ft1" + "0".repeat(62));
  assert.equal(verifyTag40(zero, 4314, contract), true);
  assert.equal(verifyTag40NonZero(zero, 4314, contract), false);
  assert.deepEqual(parseTag40Input(TAG40_ZERO_BASE36, 4314, contract), TAG40_ZERO);
  assert.throws(
    () => parseTag40Input(TAG40_ZERO_BASE36, 4314, contract, { nonZero: true }),
    /must be non-zero/
  );

  // Reject malformed zero: [0; 32] || nonzero
  const badZero = new Uint8Array(40);
  badZero[39] = 1;
  assert.equal(verifyTag40(badZero, 4314, contract), false);
  assert.equal(verifyTag40NonZero(badZero, 4314, contract), false);
  assert.throws(() => parseTag40Input(badZero, 4314, contract), /checksum mismatch/);

  // Max 40-byte value (2^320 - 1) roundtrips cleanly; "ft1" + 62 'z' (>= 2^320) MUST reject
  const maxBytes = new Uint8Array(40).fill(0xff);
  const maxStr = encodeTag40Base36(maxBytes);
  assert.equal(maxStr.length, 65);
  assert.deepEqual(decodeTag40Base36Unchecked(maxStr), maxBytes);
  assert.throws(() => decodeTag40Base36Unchecked("ft1" + "z".repeat(62)), /overflows 40 bytes/);

  // Single-character flip MUST fail checksum
  const validStr = "ft1bpbohigc6fh1t8wd9njfrlaao6lpcky4k1w04xnlsmymqbb3pup75k0j7swsse";
  const flipped =
    validStr.slice(0, 20) + (validStr[20] === "a" ? "b" : "a") + validStr.slice(21);
  assert.throws(() => decodeTag40Base36(flipped, 4314, contract), /checksum mismatch/);

  // Reject wrong prefix, mixed-case prefix, wrong length, non-Base36 chars, fort1..., and 32B raw hex
  assert.throws(() => decodeTag40Base36Unchecked("ab1" + "0".repeat(62)), /must start with 'ft1'/);
  assert.throws(() => decodeTag40Base36Unchecked("Ft1" + "0".repeat(62)), /must start with 'ft1'/);
  assert.throws(() => decodeTag40Base36Unchecked("ft1" + "0".repeat(61)), /must be 65 characters/);
  assert.throws(() => decodeTag40Base36Unchecked("ft1" + "0".repeat(63)), /must be 65 characters/);
  assert.throws(() => decodeTag40Base36Unchecked("ft1" + "0".repeat(61) + "-"), /invalid base36/);
  assert.throws(() => parseTag40Input(contract, 4314, contract), /rejects raw fort1/);
  assert.throws(() => parseTag40Input(new Uint8Array(32).fill(1), 4314, contract), /exactly 40 bytes/);
  assert.throws(() => parseTag40Input("11".repeat(32), 4314, contract), /exactly 40 bytes/);
});

test("[v0.9.4 tag40] Wallet deriveCallerTag40 / deriveContractTag40 & getWalletShieldedContractTag40", async () => {
  await initFortZk();
  const wallet = WebAuthnPrfWallet.fromMasterSecret(new Uint8Array(32).fill(0x55), 0);
  const tokenA = advisoryPoolAddressForChain(4314);
  const tokenB = investorPoolAddressForChain(4314);

  const t1 = wallet.deriveCallerTag40(tokenA, 4314);
  const t2 = wallet.deriveContractTag40(tokenA, 4314);
  const t3 = getWalletShieldedContractTag40(wallet, tokenA, 4314);
  assert.deepEqual(t1, t2);
  assert.deepEqual(t1, t3);
  assert.equal(t1.raw.length, 32);
  assert.equal(t1.bytes.length, 40);
  assert.equal(t1.base36.length, 65);
  assert.ok(t1.base36.startsWith("ft1"));
  assert.deepEqual(t1.raw, wallet.deriveContractTag(tokenA));
  assert.equal(verifyTag40NonZero(t1.bytes, 4314, tokenA), true);
  assert.equal(verifyTag40(t1.base36, 4314, tokenB), false);
  assert.equal(verifyTag40(t1.base36, 4134, tokenA), false);

  // Ephemeral salt changes raw tag & base36 while remaining valid for (4314, tokenA)
  const salt = new Uint8Array(32).fill(0x07);
  const salted = wallet.deriveCallerTag40(tokenA, 4314, salt);
  assert.notEqual(salted.base36, t1.base36);
  assert.equal(verifyTag40NonZero(salted.base36, 4314, tokenA), true);

  // Zeroized wallet refuses tag40 derivation
  wallet.zeroize();
  assert.throws(() => wallet.deriveCallerTag40(tokenA, 4314), /zeroized/);
});

test("[v0.9.4 tag40] Canonical FIP-4 selectors & FRC-165 interface IDs across FRC suite", () => {
  // IFRC20 + Push + Receiver + Testnet Faucet
  assert.equal("0x" + bytesToHex(FRC20_INTERFACE_ID), "0x4b0d7034");
  assert.equal(fip4SelectorHex("balanceOf(tag40)"), "0x900a5b6b");
  assert.equal(fip4SelectorHex("transfer(tag40,uint256)"), "0x0983a48d");
  assert.equal(fip4SelectorHex("approve(tag40,uint256)"), "0x3ae532dd");
  assert.equal(fip4SelectorHex("allowance(tag40,tag40)"), "0xc6a48dc1");
  assert.equal(fip4SelectorHex("transferFrom(tag40,tag40,uint256)"), "0x62bc3bd8");
  assert.equal(fip4SelectorHex("faucetDrip(tag40)"), "0xa731138a");
  assert.equal("0x" + bytesToHex(FRC20_PUSH_INTERFACE_ID), "0x5c766278");
  assert.equal(fip4SelectorHex("transferAndCall(address,uint256,bytes)"), "0x5c766278");
  assert.equal("0x" + bytesToHex(FRC20_RECEIVER_INTERFACE_ID), "0xad537fe0");
  assert.equal(fip4SelectorHex("onFRC20Received(bytes40,uint256,bytes)"), "0xad537fe0");

  // IFRC721 + Push + Receiver
  assert.equal("0x" + bytesToHex(FRC721_INTERFACE_ID), "0xa5c4de59");
  assert.equal("0x" + bytesToHex(FRC721_PUSH_INTERFACE_ID), "0x58708dd5");
  assert.equal("0x" + bytesToHex(FRC721_RECEIVER_INTERFACE_ID), "0x1394f8fe");

  // IFRC1155 + Push + Receiver
  assert.equal("0x" + bytesToHex(FRC1155_INTERFACE_ID), "0x00fa2733");
  assert.equal("0x" + bytesToHex(FRC1155_PUSH_INTERFACE_ID), "0xa5459cbf");
  assert.equal("0x" + bytesToHex(FRC1155_RECEIVER_INTERFACE_ID), "0xf2b481dc");

  // IFRC4626
  assert.equal("0x" + bytesToHex(FRC4626_INTERFACE_ID), "0xa9c00f7e");

  // IFRC2634ScopedPermit
  assert.equal("0x" + bytesToHex(FRC2634_SCOPED_PERMIT_INTERFACE_ID), "0x3d5937a6");
  assert.equal(
    fip4SelectorHex(
      "consumeScopedPermitAndCall(bytes32,address,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,bytes32,uint128,uint128,u64,bytes,bytes)"
    ),
    "0xc6d5e2bd"
  );

  // IFRC135AliasRegistry
  assert.equal("0x" + bytesToHex(FRC135_ALIAS_REGISTRY_INTERFACE_ID), "0xfcee43e3");
  assert.equal(fip4SelectorHex("proposeOwnership(bytes32,tag40)"), "0xd314cbd8");
});

test("[v0.9.4 tag40] ABI codec for tag40, bytes40, address, arrays, legacy tag32, and FRC-20 / RPC helpers", async (t) => {
  const contractAddr = advisoryPoolAddressForChain(4314);
  const otherContract = investorPoolAddressForChain(4314);
  const rawA = hexToBytes("789deb4f44f66363ffd4063cee76172af8a68f46cdf672572172db42616ca93b");
  const tagA = deriveTag40(rawA, 4314, contractAddr);
  const tagAB36 = encodeTag40Base36(tagA);
  const rawB = hexToBytes("6d252a3eae68c666ef4e0d242d326b4720c9da6554ca5f5caa881863d151513a");
  const tagB = deriveTag40(rawB, 4314, contractAddr);
  const tagBB36 = encodeTag40Base36(tagB);

  // canonicalizeFip4Type preserves address, tag40, bytes40, tag32 & arrays
  assert.equal(canonicalizeFip4Type("address"), "address");
  assert.equal(canonicalizeFip4Type("tag40"), "tag40");
  assert.equal(canonicalizeFip4Type("bytes40"), "bytes40");
  assert.equal(canonicalizeFip4Type("tag32"), "tag32");
  assert.equal(canonicalizeFip4Type("tag40[]"), "tag40[]");
  assert.equal(canonicalizeFip4Type("bytes40[]"), "bytes40[]");
  assert.equal(canonicalizeFip4Type("address[]"), "address[]");

  // Single param encode/decode round-trip
  assert.deepEqual(encodeAbiParam("tag40", tagAB36), tagA);
  assert.deepEqual(encodeAbiParam("tag40", "0x" + bytesToHex(tagA)), tagA);
  assert.deepEqual(encodeAbiParam("tag40", tagA), tagA);
  assert.equal(decodeAbiParam("tag40", tagA).value, tagAB36);
  assert.equal(decodeAbiParam("tag40", tagA).nextOffset, 40);

  assert.deepEqual(encodeAbiParam("bytes40", tagAB36), tagA);
  assert.deepEqual(encodeAbiParam("bytes40", tagA), tagA);
  assert.equal(decodeAbiParam("bytes40", tagA).value, "0x" + bytesToHex(tagA));

  const addrBytes = encodeAbiParam("address", contractAddr);
  assert.equal(addrBytes.length, 32);
  assert.equal(decodeAbiParam("address", addrBytes).value, contractAddr);

  // Legacy tag32 still works
  assert.deepEqual(encodeAbiParam("tag32", rawA), rawA);
  assert.equal(decodeAbiParam("tag32", rawA).value, "0x" + bytesToHex(rawA));

  // Strict type separation
  assert.throws(() => encodeAbiParam("tag40", contractAddr), /rejects raw fort1/);
  assert.throws(() => encodeAbiParam("bytes40", contractAddr), /rejects 32-byte fort1/);
  assert.throws(() => encodeAbiParam("address", tagAB36), /rejects 40-byte ft1/);
  assert.throws(() => encodeAbiParam("tag32", tagAB36), /legacy 32-byte raw tag/);

  // Optional (chainId, contractAddress) checksum check in encodeCall
  const abi = {
    entries: [
      {
        kind: "function" as const,
        name: "balanceOfBatch",
        signature: "balanceOfBatch(tag40[],bytes40[],address[])",
        inputs: [
          { name: "accounts", type: "tag40[]" },
          { name: "extTags", type: "bytes40[]" },
          { name: "contracts", type: "address[]" },
        ],
        outputs: [
          { name: "primary", type: "tag40" },
          { name: "ext", type: "bytes40" },
          { name: "target", type: "address" },
        ],
      },
    ],
  };
  const cd = encodeCall(
    abi,
    "balanceOfBatch",
    [[tagAB36, tagBB36], [tagAB36], [contractAddr, otherContract]],
    { chainId: 4314, contractAddress: contractAddr }
  );
  assert.deepEqual(
    cd.slice(0, 4),
    fip4Selector("balanceOfBatch(tag40[],bytes40[],address[])")
  );
  // 4 + (2 + 80) + (2 + 40) + (2 + 64) = 194 bytes
  assert.equal(cd.length, 4 + 2 + 80 + 2 + 40 + 2 + 64);

  // Wrong contract in verify opts MUST fail on tag40[] element
  assert.throws(
    () =>
      encodeCall(abi, "balanceOfBatch", [[tagAB36], [tagAB36], [contractAddr]], {
        chainId: 4314,
        contractAddress: otherContract,
      }),
    /checksum mismatch/
  );

  // Multi-output decodeResult round-trips (tag40, bytes40, address)
  const rawReturn = new Uint8Array(40 + 40 + 32);
  rawReturn.set(tagA, 0);
  rawReturn.set(tagB, 40);
  rawReturn.set(addrBytes, 80);
  const [decTag, decBytes40, decAddr] = decodeResult<[string, string, string]>(
    abi,
    "balanceOfBatch",
    rawReturn
  );
  assert.equal(decTag, tagAB36);
  assert.equal(decBytes40, "0x" + bytesToHex(tagB));
  assert.equal(decAddr, contractAddr);

  // FRC-20 tag40 encoders
  assert.equal(bytesToHex(encodeFrc20BalanceOf(tagAB36).slice(0, 4)), "900a5b6b");
  assert.equal(encodeFrc20BalanceOf(tagAB36).length, 44);
  assert.equal(bytesToHex(encodeFrc20Transfer(tagAB36, 99n).slice(0, 4)), "0983a48d");
  assert.equal(bytesToHex(encodeFrc20Approve(tagAB36, 99n).slice(0, 4)), "3ae532dd");
  assert.equal(bytesToHex(encodeFrc20Allowance(tagAB36, tagBB36).slice(0, 4)), "c6a48dc1");
  assert.equal(encodeFrc20Allowance(tagAB36, tagBB36).length, 84);
  assert.equal(bytesToHex(encodeFrc20TransferFrom(tagAB36, tagBB36, 5n).slice(0, 4)), "62bc3bd8");
  assert.equal(encodeFrc20TransferFrom(tagAB36, tagBB36, 5n).length, 116);
  assert.equal(bytesToHex(encodeTestnetFaucetDrip(tagAB36).slice(0, 4)), "a731138a");
  assert.equal(bytesToHex(encodeFrc20TransferAndCall(otherContract, 10n).slice(0, 4)), "5c766278");
  assert.throws(() => encodeFrc20TransferAndCall(tagAB36, 10n), /not a 40-byte ft1/);
  assert.equal(bytesToHex(encodeFrc20OnReceived(tagAB36, 10n).slice(0, 4)), "ad537fe0");
  assert.equal(frc20BalanceStorageKeyHex(tagAB36), frc20BalanceStorageKeyHex(rawA));

  // FortitudeRpcClient.getFrc20Balance sends balanceOf(tag40) (0x900a5b6b + 40B)
  const rpc = new FortitudeRpcClient("https://rpc.invalid");
  let sentCallHex = "";
  t.mock.method(globalThis, "fetch", async (_url: string, init: RequestInit) => {
    const body = JSON.parse(String(init.body));
    sentCallHex = body.data_hex;
    return Response.json({ output_hex: bytesToHex(u256le(123456n)) });
  });
  const bal = await rpc.getFrc20Balance(contractAddr, tagAB36, 4314);
  assert.equal(bal, 123456n);
  assert.equal(sentCallHex, "900a5b6b" + bytesToHex(tagA));
});
