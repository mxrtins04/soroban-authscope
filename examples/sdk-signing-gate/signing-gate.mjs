import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { authorizeEntry, xdr } from "@stellar/stellar-sdk";

/**
 * Computes the lowercase hex SHA-256 digest of a canonical XDR object's binary encoding.
 *
 * IMPORTANT: This digest binds the AuthScope policy decision to the exact canonical XDR
 * object evaluated. It is NOT the Stellar protocol signing hash (`HashIdPreimageSorobanAuthorization`),
 * which `@stellar/stellar-sdk`'s `authorizeEntry` computes separately with network passphrase,
 * nonce, and signature expiration ledger.
 */
export function canonicalXdrSha256(xdrObject) {
  return createHash("sha256").update(xdrObject.toXDR()).digest("hex");
}

/**
 * Invokes `soroban-authscope check` on a standalone `SorobanAuthorizationEntry` base64 string.
 */
export function evaluateEntryWithAuthScope(binaryPath, entryBase64, policyPath) {
  const result = spawnSync(binaryPath, ["check", "-", "--policy", policyPath], {
    input: entryBase64,
    encoding: "utf8",
  });
  if (result.error) {
    throw result.error;
  }
  const report = JSON.parse(result.stdout);
  return {
    exitCode: result.status,
    report,
  };
}

/**
 * Invokes `soroban-authscope check-tx` on a `TransactionEnvelope` base64 string.
 */
export function evaluateEnvelopeWithAuthScope(
  binaryPath,
  envelopeBase64,
  policyPath,
  allowNonSoroban = false,
) {
  const args = ["check-tx", "-", "--policy", policyPath];
  if (allowNonSoroban) {
    args.push("--allow-non-soroban");
  }
  const result = spawnSync(binaryPath, args, {
    input: envelopeBase64,
    encoding: "utf8",
  });
  if (result.error) {
    throw result.error;
  }
  const report = JSON.parse(result.stdout);
  return {
    exitCode: result.status,
    report,
  };
}

/**
 * Pre-signing gate for a standalone `SorobanAuthorizationEntry`.
 *
 * 1. Evaluates `entry` against `policyPath` via `soroban-authscope check`.
 * 2. Fails closed before signing if status != "policy_pass" or exitCode != 0.
 * 3. Recomputes SHA-256 of the exact candidate XDR object about to be signed
 *    (`candidateForSigning ?? entry`) and compares against `report.entry_xdr_sha256`.
 * 4. Fails closed with `DIGEST_MISMATCH` before signing if they differ.
 * 5. Only after both checks succeed, calls `sdkSigner` (defaulting to `@stellar/stellar-sdk`
 *    `authorizeEntry`) on the verified candidate object.
 */
export async function gateAndSignEntry({
  binaryPath,
  entry,
  policyPath,
  signerKeypair,
  validUntilLedgerSeq,
  networkPassphrase,
  candidateForSigning = entry,
  sdkSigner = authorizeEntry,
}) {
  const checkedBase64 = entry.toXDR("base64");
  const { exitCode, report } = evaluateEntryWithAuthScope(
    binaryPath,
    checkedBase64,
    policyPath,
  );

  if (exitCode !== 0 || report.status !== "policy_pass") {
    const err = new Error(
      `AuthScope rejected entry (exit=${exitCode}, status=${report.status})`,
    );
    err.code = "POLICY_REJECTED";
    err.exitCode = exitCode;
    err.report = report;
    throw err;
  }

  // Snapshot canonical bytes once, verify SHA-256 against the AuthScope decision, and
  // reconstruct an isolated XDR instance from those exact verified bytes so caller-side
  // shared-reference mutation cannot alter the object passed into `sdkSigner`.
  const verifiedBytes = Buffer.from(candidateForSigning.toXDR());
  const candidateDigest = createHash("sha256").update(verifiedBytes).digest("hex");
  if (candidateDigest !== report.entry_xdr_sha256) {
    const err = new Error(
      `Signing-boundary digest mismatch: checked=${report.entry_xdr_sha256} candidate=${candidateDigest}`,
    );
    err.code = "DIGEST_MISMATCH";
    err.expected = report.entry_xdr_sha256;
    err.actual = candidateDigest;
    throw err;
  }

  const isolatedCandidate = xdr.SorobanAuthorizationEntry.fromXDR(verifiedBytes);
  const signedEntry = await sdkSigner(
    isolatedCandidate,
    signerKeypair,
    validUntilLedgerSeq,
    networkPassphrase,
  );

  return {
    checkedDigest: report.entry_xdr_sha256,
    report,
    signedEntry,
  };
}

/**
 * Pre-signing gate for a `TransactionEnvelope` + target `(operationIndex, entryIndex)` slot.
 *
 * Verifies BOTH the parent `envelope_xdr_sha256` AND the target `(operationIndex, entryIndex)`
 * entry digest against the AuthScope `check-tx` report before invoking `sdkSigner`.
 */
export async function gateAndSignEnvelopeEntry({
  binaryPath,
  envelope,
  operationIndex,
  entryIndex,
  policyPath,
  signerKeypair,
  validUntilLedgerSeq,
  networkPassphrase,
  candidateEnvelope = envelope,
  sdkSigner = authorizeEntry,
}) {
  const checkedBase64 = envelope.toXDR("base64");
  const { exitCode, report } = evaluateEnvelopeWithAuthScope(
    binaryPath,
    checkedBase64,
    policyPath,
  );

  if (exitCode !== 0 || report.status !== "policy_pass") {
    const err = new Error(
      `AuthScope rejected envelope (exit=${exitCode}, status=${report.status})`,
    );
    err.code = "ENVELOPE_REJECTED";
    err.exitCode = exitCode;
    err.report = report;
    throw err;
  }

  // Snapshot canonical envelope bytes once, verify against `envelope_xdr_sha256`, and
  // extract the target slot from a freshly decoded isolated envelope so caller-side
  // mutation of `candidateEnvelope` cannot affect the object handed to `sdkSigner`.
  const verifiedEnvelopeBytes = Buffer.from(candidateEnvelope.toXDR());
  const candidateEnvelopeDigest = createHash("sha256")
    .update(verifiedEnvelopeBytes)
    .digest("hex");
  if (candidateEnvelopeDigest !== report.envelope.envelope_xdr_sha256) {
    const err = new Error(
      `Envelope digest mismatch: checked=${report.envelope.envelope_xdr_sha256} candidate=${candidateEnvelopeDigest}`,
    );
    err.code = "ENVELOPE_DIGEST_MISMATCH";
    throw err;
  }

  const slot = report.envelope.entries.find(
    (item) =>
      item.operation_index === operationIndex && item.entry_index === entryIndex,
  );
  if (!slot || slot.status !== "policy_pass") {
    const err = new Error(
      `Missing or unapproved bound entry at (op=${operationIndex}, entry=${entryIndex})`,
    );
    err.code = "MISSING_BOUND_ENTRY";
    throw err;
  }

  const isolatedEnvelope = xdr.TransactionEnvelope.fromXDR(verifiedEnvelopeBytes);
  const innerTx =
    isolatedEnvelope.type === "envelopeTypeTxFeeBump"
      ? isolatedEnvelope.feeBump.tx.innerTx.v1.tx
      : isolatedEnvelope.v1.tx;
  const op = innerTx.operations[operationIndex];
  const candidateEntry = op?.body?.invokeHostFunctionOp?.auth?.[entryIndex];
  if (!candidateEntry) {
    const err = new Error(
      `Candidate envelope has no auth entry at (op=${operationIndex}, entry=${entryIndex})`,
    );
    err.code = "MISSING_BOUND_ENTRY";
    throw err;
  }

  const verifiedEntryBytes = Buffer.from(candidateEntry.toXDR());
  const entryDigest = createHash("sha256").update(verifiedEntryBytes).digest("hex");
  if (entryDigest !== slot.entry_xdr_sha256) {
    const err = new Error(
      `Slot entry digest mismatch at (op=${operationIndex}, entry=${entryIndex})`,
    );
    err.code = "ENTRY_SLOT_MISMATCH";
    throw err;
  }

  const isolatedEntry = xdr.SorobanAuthorizationEntry.fromXDR(verifiedEntryBytes);
  const signedEntry = await sdkSigner(
    isolatedEntry,
    signerKeypair,
    validUntilLedgerSeq,
    networkPassphrase,
  );

  return {
    envelopeDigest: report.envelope.envelope_xdr_sha256,
    entryDigest: slot.entry_xdr_sha256,
    signedEntry,
  };
}

export function decodeEntryBase64(b64) {
  return xdr.SorobanAuthorizationEntry.fromXDR(b64.trim(), "base64");
}

export function decodeEnvelopeBase64(b64) {
  return xdr.TransactionEnvelope.fromXDR(b64.trim(), "base64");
}
