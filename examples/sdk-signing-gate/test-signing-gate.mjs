import assert from "node:assert/strict";
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { authorizeEntry, Keypair, Networks, xdr } from "@stellar/stellar-sdk";
import {
  decodeEntryBase64,
  decodeEnvelopeBase64,
  gateAndSignEntry,
  gateAndSignEnvelopeEntry,
} from "./signing-gate.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "../..");
const BINARY =
  process.env.AUTHSCOPE_BIN ??
  join(REPO_ROOT, "target", "debug", "soroban-authscope");

const FLAGSHIP_ENTRY_B64 = readFileSync(
  join(REPO_ROOT, "examples/flagship/router-swap.xdr.b64"),
  "utf8",
);
const WRONG_RECIPIENT_B64 = readFileSync(
  join(REPO_ROOT, "examples/flagship/wrong-recipient.xdr.b64"),
  "utf8",
);
const FLAGSHIP_POLICY_PATH = join(REPO_ROOT, "examples/flagship/policy.json");
const FLAGSHIP_TX_B64 = readFileSync(
  join(REPO_ROOT, "examples/flagship/router-swap-tx.xdr.b64"),
  "utf8",
);
const TESTNET_ENTRY_B64 = readFileSync(
  join(REPO_ROOT, "examples/testnet-rpc/xlm-sac-transfer.xdr.b64"),
  "utf8",
);
const TESTNET_POLICY_PATH = join(REPO_ROOT, "examples/testnet-rpc/policy.json");

/**
 * Creates a policy identical to the flagship policy except `expected_signer` matches
 * our deterministic test Keypair's public key and `address_v2` credentials, and rewrites
 * the entry's `address_v2` address to that test keypair so `@stellar/stellar-sdk`
 * `authorizeEntry` produces a real Ed25519 signature for that keypair.
 */
function prepareSignableFixture(tempDir) {
  const keypair = Keypair.fromRawEd25519Seed(Buffer.alloc(32, 0x42));
  const signerAddress = xdr.ScAddress.scAddressTypeAccount(
    xdr.PublicKey.publicKeyTypeEd25519(keypair.rawPublicKey()),
  );

  const entry = decodeEntryBase64(FLAGSHIP_ENTRY_B64);
  entry.credentials.addressV2.address = signerAddress;

  const policy = JSON.parse(readFileSync(FLAGSHIP_POLICY_PATH, "utf8"));
  policy.rules[0].condition.address = keypair.publicKey();
  const policyPath = join(tempDir, "signable-policy.json");
  writeFileSync(policyPath, JSON.stringify(policy, null, 2));

  return { keypair, entry, policyPath };
}

test("valid authorization entry passes AuthScope, matches canonical digest, and is signed by @stellar/stellar-sdk authorizeEntry", async () => {
  const tempDir = mkdtempSync(join(tmpdir(), "authscope-sdk-"));
  try {
    const { keypair, entry, policyPath } = prepareSignableFixture(tempDir);
    let signCallCount = 0;
    const instrumentedAuthorizeEntry = async (...args) => {
      signCallCount += 1;
      return authorizeEntry(...args);
    };

    const result = await gateAndSignEntry({
      binaryPath: BINARY,
      entry,
      policyPath,
      signerKeypair: keypair,
      validUntilLedgerSeq: 100_000,
      networkPassphrase: Networks.TESTNET,
      sdkSigner: instrumentedAuthorizeEntry,
    });

    assert.equal(signCallCount, 1, "authorizeEntry must be called exactly once");
    assert.equal(result.checkedDigest.length, 64);

    // Verify the SDK actually replaced `scvVoid` with a non-void Ed25519 signature vector
    const sig = result.signedEntry.credentials.addressV2.signature;
    assert.notEqual(
      sig.type,
      "scvVoid",
      "signed entry must carry a real SDK-generated signature, not void",
    );
    assert.equal(sig.type, "scvVec");
    assert.equal(sig.vec.length, 1);
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test("negative cases block @stellar/stellar-sdk authorizeEntry (signCallCount === 0)", async () => {
  const tempDir = mkdtempSync(join(tmpdir(), "authscope-sdk-neg-"));
  try {
    const { keypair, entry, policyPath } = prepareSignableFixture(tempDir);
    let signCallCount = 0;
    const instrumentedAuthorizeEntry = async (...args) => {
      signCallCount += 1;
      return authorizeEntry(...args);
    };

    // 1. Changed recipient fails policy before signing
    const wrongRecipient = decodeEntryBase64(WRONG_RECIPIENT_B64);
    await assert.rejects(
      () =>
        gateAndSignEntry({
          binaryPath: BINARY,
          entry: wrongRecipient,
          policyPath,
          signerKeypair: keypair,
          validUntilLedgerSeq: 100_000,
          networkPassphrase: Networks.TESTNET,
          sdkSigner: instrumentedAuthorizeEntry,
        }),
      (err) => err.code === "POLICY_REJECTED" && err.exitCode === 2,
    );
    assert.equal(signCallCount, 0);

    // 2. Valid entry checked, but swapped with wrong-recipient object at signing boundary -> DIGEST_MISMATCH
    await assert.rejects(
      () =>
        gateAndSignEntry({
          binaryPath: BINARY,
          entry,
          candidateForSigning: wrongRecipient,
          policyPath,
          signerKeypair: keypair,
          validUntilLedgerSeq: 100_000,
          networkPassphrase: Networks.TESTNET,
          sdkSigner: instrumentedAuthorizeEntry,
        }),
      (err) => err.code === "DIGEST_MISMATCH",
    );
    assert.equal(signCallCount, 0);

    // 3. Changed invocation tree (dropping child sub-invocation) fails policy before signing
    const alteredTree = decodeEntryBase64(entry.toXDR("base64"));
    alteredTree.rootInvocation.subInvocations = [];
    await assert.rejects(
      () =>
        gateAndSignEntry({
          binaryPath: BINARY,
          entry: alteredTree,
          policyPath,
          signerKeypair: keypair,
          validUntilLedgerSeq: 100_000,
          networkPassphrase: Networks.TESTNET,
          sdkSigner: instrumentedAuthorizeEntry,
        }),
      (err) => err.code === "POLICY_REJECTED" && err.exitCode === 2,
    );
    assert.equal(signCallCount, 0);

    // 4. Changed amount exceeding arg_bounds cap on real Testnet XLM SAC entry -> rejected before signing
    const overCap = decodeEntryBase64(TESTNET_ENTRY_B64);
    overCap.rootInvocation.function.contractFn.args[2] = xdr.ScVal.scvI128(
      new xdr.Int128Parts({
        hi: xdr.Int64.fromString("0"),
        lo: xdr.Uint64.fromString("10000001"),
      }),
    );
    await assert.rejects(
      () =>
        gateAndSignEntry({
          binaryPath: BINARY,
          entry: overCap,
          policyPath: TESTNET_POLICY_PATH,
          signerKeypair: keypair,
          validUntilLedgerSeq: 100_000,
          networkPassphrase: Networks.TESTNET,
          sdkSigner: instrumentedAuthorizeEntry,
        }),
      (err) => err.code === "POLICY_REJECTED" && err.exitCode === 2,
    );
    assert.equal(signCallCount, 0);

    // 5. Unsupported construct (CreateContractV2HostFn) -> exit 1 before signing
    const unsupported = decodeEntryBase64(entry.toXDR("base64"));
    unsupported.rootInvocation.function =
      xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeCreateContractV2HostFn(
        new xdr.CreateContractArgsV2({
          contractIdPreimage: xdr.ContractIdPreimage.contractIdPreimageFromAsset(
            xdr.Asset.assetTypeNative(),
          ),
          executable: xdr.ContractExecutable.contractExecutableStellarAsset(),
          constructorArgs: [],
        }),
      );
    await assert.rejects(
      () =>
        gateAndSignEntry({
          binaryPath: BINARY,
          entry: unsupported,
          policyPath,
          signerKeypair: keypair,
          validUntilLedgerSeq: 100_000,
          networkPassphrase: Networks.TESTNET,
          sdkSigner: instrumentedAuthorizeEntry,
        }),
      (err) =>
        err.code === "POLICY_REJECTED" &&
        err.exitCode === 1 &&
        err.report.status === "unsupported_policy_input",
    );
    assert.equal(signCallCount, 0);
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test("envelope signing gate blocks mutated parent envelope and missing/wrong entry slots (signCallCount === 0)", async () => {
  const keypair = Keypair.fromRawEd25519Seed(Buffer.alloc(32, 0x42));
  let signCallCount = 0;
  const instrumentedAuthorizeEntry = async (...args) => {
    signCallCount += 1;
    return authorizeEntry(...args);
  };

  const envelope = decodeEnvelopeBase64(FLAGSHIP_TX_B64);

  // 1. Mutated parent envelope (sequence number changed from 1 -> 2) fails with ENVELOPE_DIGEST_MISMATCH
  const mutatedEnvelope = decodeEnvelopeBase64(FLAGSHIP_TX_B64);
  mutatedEnvelope.v1.tx.seqNum = xdr.Int64.fromString("2");

  await assert.rejects(
    () =>
      gateAndSignEnvelopeEntry({
        binaryPath: BINARY,
        envelope,
        candidateEnvelope: mutatedEnvelope,
        operationIndex: 0,
        entryIndex: 0,
        policyPath: FLAGSHIP_POLICY_PATH,
        signerKeypair: keypair,
        validUntilLedgerSeq: 100_000,
        networkPassphrase: Networks.TESTNET,
        sdkSigner: instrumentedAuthorizeEntry,
      }),
    (err) => err.code === "ENVELOPE_DIGEST_MISMATCH",
  );
  assert.equal(signCallCount, 0);

  // 2. Wrong / missing slot (operationIndex=0, entryIndex=1) fails closed with MISSING_BOUND_ENTRY
  await assert.rejects(
    () =>
      gateAndSignEnvelopeEntry({
        binaryPath: BINARY,
        envelope,
        operationIndex: 0,
        entryIndex: 1,
        policyPath: FLAGSHIP_POLICY_PATH,
        signerKeypair: keypair,
        validUntilLedgerSeq: 100_000,
        networkPassphrase: Networks.TESTNET,
        sdkSigner: instrumentedAuthorizeEntry,
      }),
    (err) => err.code === "MISSING_BOUND_ENTRY",
  );
  assert.equal(signCallCount, 0);
});

test("multi-entry TxFeeBump treasury scenario signs valid slot (1,0) and blocks over-cap & mutated fee-bump", async () => {
  const keypair = Keypair.fromRawEd25519Seed(Buffer.alloc(32, 0x42));
  const treasuryPolicy = join(REPO_ROOT, "examples/multi-entry-treasury/policy.json");
  const validFeeBump = decodeEnvelopeBase64(
    readFileSync(
      join(REPO_ROOT, "examples/multi-entry-treasury/valid-feebump-tx.xdr.b64"),
      "utf8",
    ),
  );
  const overcapFeeBump = decodeEnvelopeBase64(
    readFileSync(
      join(REPO_ROOT, "examples/multi-entry-treasury/overcap-op1-feebump-tx.xdr.b64"),
      "utf8",
    ),
  );

  let signCallCount = 0;
  const instrumentedAuthorizeEntry = async (...args) => {
    signCallCount += 1;
    return authorizeEntry(...args);
  };

  // 1. Valid TxFeeBump slot (op=1, entry=0) passes and is signed by @stellar/stellar-sdk authorizeEntry
  const signed = await gateAndSignEnvelopeEntry({
    binaryPath: BINARY,
    envelope: validFeeBump,
    operationIndex: 1,
    entryIndex: 0,
    policyPath: treasuryPolicy,
    signerKeypair: keypair,
    validUntilLedgerSeq: 200_000,
    networkPassphrase: Networks.TESTNET,
    sdkSigner: instrumentedAuthorizeEntry,
  });
  assert.equal(signCallCount, 1);
  assert.equal(signed.signedEntry.credentials.addressV2.signature.type, "scvVec");

  // 2. Over-cap TxFeeBump fails policy BEFORE authorizeEntry (signCallCount stays 1)
  await assert.rejects(
    () =>
      gateAndSignEnvelopeEntry({
        binaryPath: BINARY,
        envelope: overcapFeeBump,
        operationIndex: 1,
        entryIndex: 0,
        policyPath: treasuryPolicy,
        signerKeypair: keypair,
        validUntilLedgerSeq: 200_000,
        networkPassphrase: Networks.TESTNET,
        sdkSigner: instrumentedAuthorizeEntry,
      }),
    (err) => err.code === "ENVELOPE_REJECTED" && err.exitCode === 2,
  );
  assert.equal(signCallCount, 1);

  // 3. Mutated fee-bump (swapping valid with overcap after check) fails with ENVELOPE_DIGEST_MISMATCH
  await assert.rejects(
    () =>
      gateAndSignEnvelopeEntry({
        binaryPath: BINARY,
        envelope: validFeeBump,
        candidateEnvelope: overcapFeeBump,
        operationIndex: 1,
        entryIndex: 0,
        policyPath: treasuryPolicy,
        signerKeypair: keypair,
        validUntilLedgerSeq: 200_000,
        networkPassphrase: Networks.TESTNET,
        sdkSigner: instrumentedAuthorizeEntry,
      }),
    (err) => err.code === "ENVELOPE_DIGEST_MISMATCH",
  );
  assert.equal(signCallCount, 1);

  // 4. Non-existent slot (op=1, entry=1) fails closed with MISSING_BOUND_ENTRY
  await assert.rejects(
    () =>
      gateAndSignEnvelopeEntry({
        binaryPath: BINARY,
        envelope: validFeeBump,
        operationIndex: 1,
        entryIndex: 1,
        policyPath: treasuryPolicy,
        signerKeypair: keypair,
        validUntilLedgerSeq: 200_000,
        networkPassphrase: Networks.TESTNET,
        sdkSigner: instrumentedAuthorizeEntry,
      }),
    (err) => err.code === "MISSING_BOUND_ENTRY",
  );
  assert.equal(signCallCount, 1);
});
