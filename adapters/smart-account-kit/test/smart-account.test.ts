import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { Address, Keypair, Networks, nativeToScVal, xdr } from "@stellar/stellar-sdk";
import { computeEntryAuthDigest, Ed25519Signer, signAuthEntryWithSigners } from "smart-account-kit";
import { GateError, xdrDigest } from "@soroban-authscope/core";
import { createSmartAccountAdapter, type SmartAccountSignApi } from "../src/index.js";

const root = fileURLToPath(new URL("../../../../", import.meta.url));
const binaryPath = process.env.AUTHSCOPE_BIN ?? join(root, "target/debug/soroban-authscope");
const wallet = Address.contract(Buffer.alloc(32, 0x83));
const verifier = Address.contract(Buffer.alloc(32, 0x84)).toString();
const original = xdr.SorobanAuthorizationEntry.fromXDR(readFileSync(join(root, "examples/testnet-rpc/xlm-sac-transfer.xdr.b64"), "utf8").trim(), "base64");
const rejected = (code: string) => (error: unknown) => error instanceof GateError && error.code === code;
const expiration = 100_000;

function fixture(nonce = 42n, amount = 10_000_000n): string {
  const invocation = original.rootInvocation.function;
  assert.equal(invocation.type, "sorobanAuthorizedFunctionTypeContractFn");
  if (invocation.type !== "sorobanAuthorizedFunctionTypeContractFn") throw new Error("expected transfer");
  const transfer = new xdr.InvokeContractArgs({ contractAddress: invocation.contractFn.contractAddress,
    functionName: invocation.contractFn.functionName, args: [xdr.ScVal.scvAddress(wallet.toScAddress()), invocation.contractFn.args[1]!, nativeToScVal(amount, { type: "i128" })] });
  return new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials.sorobanCredentialsAddressV2(new xdr.SorobanAddressCredentials({
      address: wallet.toScAddress(), nonce, signatureExpirationLedger: 0, signature: xdr.ScVal.scvVoid(),
    })), rootInvocation: new xdr.SorobanAuthorizedInvocation({
      function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(transfer), subInvocations: [],
    }),
  }).toXDR("base64");
}

function policy(directory: string) {
  const value = JSON.parse(readFileSync(join(root, "examples/testnet-rpc/policy.json"), "utf8"));
  value.rules[0].condition = { type: "credential", kind: "address_v2", address: wallet.toString() };
  const policyPath = join(directory, "smart-account-policy.json");
  writeFileSync(policyPath, JSON.stringify(value));
  return policyPath;
}

function realKitSigner() {
  const keypair = Keypair.fromRawEd25519Seed(Buffer.alloc(32, 0x41));
  const signer = new Ed25519Signer(keypair, verifier);
  const calls: { entry: string; ids: number[]; digest?: Buffer }[] = [];
  const kit: SmartAccountSignApi = {
    async signAuthEntry(entry, options) {
      // Wait a turn to exercise callers mutating their original option array after dispatch.
      await Promise.resolve();
      const call = { entry, ids: [...options.contextRuleIds] } as (typeof calls)[number];
      calls.push(call);
      const instrumented = { signer: signer.signer, signAuthDigest(digest: Buffer) {
        call.digest = Buffer.from(digest);
        const signature = signer.signAuthDigest(digest);
        assert.ok(keypair.verify(digest, signature));
        return signature;
      } };
      return signAuthEntryWithSigners(entry, [instrumented], {
        networkPassphrase: Networks.TESTNET, authDigestScheme: "preimage-v1",
        contextRuleIds: options.contextRuleIds,
        ...(options.expiration === undefined ? {} : { expiration: options.expiration }),
      });
    },
  };
  return { kit, calls };
}

test("actual Smart Account Kit signs the approved contract credential and binds explicit context rules", async () => {
  const dir = mkdtempSync(join(tmpdir(), "authscope-smart-account-"));
  try {
    const signer = realKitSigner();
    const adapter = createSmartAccountAdapter({ binaryPath, policyPath: policy(dir) }, signer.kit);
    const input = fixture();
    const ids = [0, 2];
    const signing = adapter.signAuthEntry(input, { contextRuleIds: ids, expiration });
    ids[1] = 99;
    const result = await signing;
    assert.equal(result.checkedDigest, xdrDigest(input));
    assert.equal(signer.calls.length, 1);
    assert.equal(signer.calls[0]?.entry, input);
    assert.deepEqual(signer.calls[0]?.ids, [0, 2]);
    const expected = computeEntryAuthDigest(Networks.TESTNET, input, expiration, [0, 2], "preimage-v1");
    assert.deepEqual(signer.calls[0]?.digest, expected.authDigest);
    const signed = xdr.SorobanAuthorizationEntry.fromXDR(result.signedXdr, "base64");
    assert.equal(signed.credentials.type, "sorobanCredentialsAddressV2");
    if (signed.credentials.type !== "sorobanCredentialsAddressV2") throw new Error("expected address v2");
    assert.equal(signed.credentials.addressV2.signatureExpirationLedger, expiration);
    assert.notEqual(signed.credentials.addressV2.signature.type, "scvVoid");
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("mismatch, policy rejection, and invalid rule IDs stop the Smart Account Kit signer", async () => {
  const dir = mkdtempSync(join(tmpdir(), "authscope-smart-account-"));
  try {
    const signer = realKitSigner();
    const adapter = createSmartAccountAdapter({ binaryPath, policyPath: policy(dir) }, signer.kit);
    const input = fixture();
    const options = { contextRuleIds: [0], expiration };
    await assert.rejects(adapter.signAuthEntry(fixture(42n, 10_000_001n), options), rejected("POLICY_REJECTED"));
    await assert.rejects(adapter.signAuthEntry(input, options, fixture(43n)), rejected("DIGEST_MISMATCH"));
    await assert.rejects(adapter.signAuthEntry(input, { contextRuleIds: [], expiration }), rejected("INVALID_CONFIGURATION"));
    await assert.rejects(adapter.signAuthEntry(input, { contextRuleIds: [0, 0], expiration }), rejected("INVALID_CONFIGURATION"));
    await assert.rejects(adapter.signAuthEntry(input, { contextRuleIds: Array(1), expiration }), rejected("INVALID_CONFIGURATION"));
    assert.equal(signer.calls.length, 0);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("refuses a signer response that changes the checked invocation or returns no signature", async () => {
  const dir = mkdtempSync(join(tmpdir(), "authscope-smart-account-"));
  try {
    const config = { binaryPath, policyPath: policy(dir) };
    const options = { contextRuleIds: [0], expiration };
    const input = fixture();
    const signer = realKitSigner();
    const changed = { async signAuthEntry(_entry: string, opts: Parameters<SmartAccountSignApi["signAuthEntry"]>[1]) {
      return signer.kit.signAuthEntry(fixture(42n, 10_000_001n), opts);
    } };
    await assert.rejects(createSmartAccountAdapter(config, changed).signAuthEntry(input, options), rejected("SIGNER_RESPONSE_MISMATCH"));
    await assert.rejects(createSmartAccountAdapter(config, { async signAuthEntry(entry) { return entry; } }).signAuthEntry(input, options), rejected("SIGNER_RESPONSE_MISMATCH"));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
