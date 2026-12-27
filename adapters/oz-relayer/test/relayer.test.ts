import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { Configuration, RelayersApi } from "@openzeppelin/relayer-sdk";
import { Keypair, Networks, TransactionBuilder, xdr } from "@stellar/stellar-sdk";
import { GateError, xdrDigest } from "@soroban-authscope/core";
import { createRelayerAdapter } from "../src/index.js";

const root = fileURLToPath(new URL("../../../../", import.meta.url));
const fixture = (file: string) => readFileSync(join(root, "examples", file), "utf8").trim();
const binaryPath = process.env.AUTHSCOPE_BIN ?? join(root, "target/debug/soroban-authscope");
const policyPath = join(root, "examples/flagship/policy.json");
const valid = fixture("flagship/router-swap-tx.xdr.b64");
const smuggled = fixture("flagship/smuggled-payment-tx.xdr.b64");
const feeBump = fixture("multi-entry-treasury/valid-feebump-tx.xdr.b64");
const overCap = fixture("multi-entry-treasury/overcap-op1-feebump-tx.xdr.b64");
const rejected = (code: string) => (error: unknown) => error instanceof GateError && error.code === code;

async function localRelayer() {
  const keypair = Keypair.fromRawEd25519Seed(Buffer.alloc(32, 0x71));
  const calls: string[] = [];
  let mode: "valid" | "changed" | "unsigned" | "failure" = "valid";
  const server = createServer(async (request, response) => {
    try {
      assert.equal(request.method, "POST");
      assert.equal(request.url, "/api/v1/relayers/local-test/sign-transaction");
      assert.equal(request.headers.authorization, "Bearer local-only");
      const parts: Buffer[] = [];
      for await (const part of request) parts.push(Buffer.from(part));
      const body = JSON.parse(Buffer.concat(parts).toString());
      assert.deepEqual(Object.keys(body), ["unsigned_xdr"]);
      const input = body.unsigned_xdr as string;
      calls.push(input);
      response.setHeader("Content-Type", "application/json");
      if (mode === "failure") { response.end(JSON.stringify({ success: false, data: null })); return; }
      const tx = TransactionBuilder.fromXDR(mode === "changed" ? smuggled : input, Networks.TESTNET);
      if (mode !== "unsigned") tx.sign(keypair);
      response.end(JSON.stringify({ success: true, data: {
        signedXdr: tx.toXDR(), signature: Buffer.from(keypair.sign(tx.hash())).toString("base64"),
      } }));
    } catch (error) {
      response.statusCode = 500;
      response.end(JSON.stringify({ error: String(error) }));
    }
  });
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  const api = new RelayersApi(new Configuration({ basePath: `http://127.0.0.1:${address.port}`,
    accessToken: "local-only", baseOptions: { timeout: 5000, proxy: false } }));
  return { api, calls, keypair, setMode: (value: typeof mode) => { mode = value; },
    close: () => new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve())) };
}

test("real OpenZeppelin SDK sends the approved v1 and fee-bump envelopes to a local signing endpoint", async () => {
  const local = await localRelayer();
  try {
    const adapter = createRelayerAdapter({ binaryPath, policyPath }, local.api, "local-test");
    const result = await adapter.signTransaction(valid);
    assert.equal(result.checkedDigest, xdrDigest(valid));
    assert.deepEqual(local.calls, [valid]);
    const signed = TransactionBuilder.fromXDR(result.signedXdr, Networks.TESTNET);
    assert.ok(local.keypair.verify(signed.hash(), Buffer.from(result.signature, "base64")));
    const treasury = createRelayerAdapter({ binaryPath, policyPath: join(root, "examples/multi-entry-treasury/policy.json") }, local.api, "local-test");
    const bumped = await treasury.signTransaction(feeBump);
    assert.equal(bumped.checkedDigest, xdrDigest(feeBump));
    assert.equal(xdr.TransactionEnvelope.fromXDR(bumped.signedXdr, "base64").type, "envelopeTypeTxFeeBump");
    assert.deepEqual(local.calls, [valid, feeBump]);
    await assert.rejects(treasury.signTransaction(overCap), rejected("POLICY_REJECTED"));
    assert.equal(local.calls.length, 2);
  } finally { await local.close(); }
});

test("policy and digest failures stop the actual Relayer SDK before any HTTP signing call", async () => {
  const local = await localRelayer();
  try {
    const adapter = createRelayerAdapter({ binaryPath, policyPath }, local.api, "local-test");
    await assert.rejects(adapter.signTransaction(smuggled), rejected("POLICY_REJECTED"));
    await assert.rejects(adapter.signTransaction(valid, smuggled), rejected("DIGEST_MISMATCH"));
    await assert.rejects(adapter.signTransaction("!!!"), rejected("INVALID_XDR"));
    const wire = xdr.TransactionEnvelope.fromXDR(valid, "base64").toXdrObject();
    assert.equal(wire.type, 2);
    if (wire.type !== 2) throw new Error("expected v1");
    const unchecked = wire.v1.tx.operations[0]!;
    assert.equal(unchecked.body.type, 24);
    if (unchecked.body.type !== 24) throw new Error("expected host function");
    wire.v1.tx.operations.push({ ...unchecked, body: { type: 24, invokeHostFunctionOp: { ...unchecked.body.invokeHostFunctionOp, auth: [] } } });
    const authless = xdr.TransactionEnvelope.fromXdrObject(wire).toXDR("base64");
    await assert.rejects(adapter.signTransaction(authless), rejected("POLICY_REJECTED"));
    assert.equal(local.calls.length, 0);
  } finally { await local.close(); }
});

test("rejects signed responses that change the body, omit signatures, or report API failure", async () => {
  const local = await localRelayer();
  try {
    const adapter = createRelayerAdapter({ binaryPath, policyPath }, local.api, "local-test");
    for (const mode of ["changed", "unsigned", "failure"] as const) {
      local.setMode(mode);
      await assert.rejects(adapter.signTransaction(valid), rejected("SIGNER_RESPONSE_MISMATCH"));
    }
    assert.deepEqual(local.calls, [valid, valid, valid]);
  } finally { await local.close(); }
});
