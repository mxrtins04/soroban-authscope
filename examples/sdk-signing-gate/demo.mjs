import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { Keypair, Networks, xdr } from "@stellar/stellar-sdk";
import { decodeEntryBase64, gateAndSignEntry } from "./signing-gate.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "../..");
const BINARY =
  process.env.AUTHSCOPE_BIN ??
  join(REPO_ROOT, "target", "debug", "soroban-authscope");

const tempDir = mkdtempSync(join(tmpdir(), "authscope-demo-"));
try {
  const keypair = Keypair.fromRawEd25519Seed(Buffer.alloc(32, 0x42));
  const signerAddress = xdr.ScAddress.scAddressTypeAccount(
    xdr.PublicKey.publicKeyTypeEd25519(keypair.rawPublicKey()),
  );

  const entry = decodeEntryBase64(
    readFileSync(join(REPO_ROOT, "examples/flagship/router-swap.xdr.b64"), "utf8"),
  );
  entry.credentials.addressV2.address = signerAddress;

  const policy = JSON.parse(
    readFileSync(join(REPO_ROOT, "examples/flagship/policy.json"), "utf8"),
  );
  policy.rules[0].condition.address = keypair.publicKey();
  const policyPath = join(tempDir, "policy.json");
  writeFileSync(policyPath, JSON.stringify(policy, null, 2));

  const signed = await gateAndSignEntry({
    binaryPath: BINARY,
    entry,
    policyPath,
    signerKeypair: keypair,
    validUntilLedgerSeq: 100_000,
    networkPassphrase: Networks.TESTNET,
  });
  console.log(
    `[PASS] AuthScope approved entry_xdr_sha256=${signed.checkedDigest}; @stellar/stellar-sdk authorizeEntry produced ${signed.signedEntry.credentials.addressV2.signature.type} signature.`,
  );

  const swapped = decodeEntryBase64(
    readFileSync(join(REPO_ROOT, "examples/flagship/wrong-recipient.xdr.b64"), "utf8"),
  );
  try {
    await gateAndSignEntry({
      binaryPath: BINARY,
      entry,
      candidateForSigning: swapped,
      policyPath,
      signerKeypair: keypair,
      validUntilLedgerSeq: 100_000,
      networkPassphrase: Networks.TESTNET,
    });
    process.exit(1);
  } catch (err) {
    console.log(`[BLOCKED] ${err.code}: ${err.message}`);
  }
} finally {
  rmSync(tempDir, { recursive: true, force: true });
}
