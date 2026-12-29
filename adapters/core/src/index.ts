import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";

const MAX_XDR_INPUT = 256 * 1024;
const SHA256 = /^[0-9a-f]{64}$/;
const VERSION_LINE = /^soroban-authscope (\d+\.\d+\.\d+)$/;

export const AUTHSCOPE_VERSION = "0.2.0";

export type GateErrorCode =
  | "INVALID_XDR"
  | "INVALID_CONFIGURATION"
  | "CHECKER_ERROR"
  | "INVALID_REPORT"
  | "POLICY_REJECTED"
  | "REPORT_DIGEST_MISMATCH"
  | "DIGEST_MISMATCH"
  | "SIGNER_RESPONSE_MISMATCH";

export class GateError extends Error {
  constructor(
    readonly code: GateErrorCode,
    message: string,
    readonly exitCode?: number | null,
  ) {
    super(message);
    this.name = "GateError";
  }
}

export interface GateConfig {
  /** Trusted local executable; never select it from a signing request. */
  readonly binaryPath: string;
  /** Trusted policy file configured by the application. */
  readonly policyPath: string;
  readonly timeoutMs?: number;
}

export interface VerifiedXdr {
  readonly xdr: string;
  readonly digest: string;
}

export function canonicalBase64(value: string): string {
  if (typeof value !== "string" || value.length > MAX_XDR_INPUT) {
    throw new GateError("INVALID_XDR", "XDR must be a bounded base64 string");
  }
  const canonical = value.trim();
  if (
    canonical.length === 0 || canonical.length % 4 !== 0 ||
    !/^[A-Za-z0-9+/]+={0,2}$/.test(canonical) ||
    Buffer.from(canonical, "base64").toString("base64") !== canonical
  ) {
    throw new GateError("INVALID_XDR", "Expected canonical padded base64 XDR");
  }
  return canonical;
}

export function xdrDigest(value: string): string {
  return createHash("sha256").update(Buffer.from(canonicalBase64(value), "base64")).digest("hex");
}

/**
 * Query and validate the local AuthScope checker executable version string.
 */
export function readCheckerVersion(binaryPath: string, timeoutMs: number = 5_000): string {
  if (!binaryPath || !Number.isSafeInteger(timeoutMs) || timeoutMs <= 0 || timeoutMs > 60_000) {
    throw new GateError("INVALID_CONFIGURATION", "A trusted checker executable and bounded timeout are required");
  }
  const result = spawnSync(binaryPath, ["--version"], {
    encoding: "utf8",
    timeout: timeoutMs,
    maxBuffer: 64 * 1024,
    shell: false,
    windowsHide: true,
  });
  if (result.error || result.signal || result.status !== 0) {
    throw new GateError("CHECKER_ERROR", "AuthScope checker failed to report its version", result.status);
  }
  const match = VERSION_LINE.exec(result.stdout.trim());
  if (!match || !match[1]) {
    throw new GateError("INVALID_REPORT", "AuthScope checker returned an unexpected version header", result.status);
  }
  return match[1];
}

function object(value: unknown): Record<string, unknown> | undefined {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? value as Record<string, unknown> : undefined;
}

function checkedReportDigest(report: Record<string, unknown>, kind: "entry" | "envelope"): string {
  let digest: unknown;
  if (kind === "entry") {
    if (!Array.isArray(report.findings) || report.findings.length !== 0) {
      throw new GateError("INVALID_REPORT", "Passing entry report must contain no findings");
    }
    digest = report.entry_xdr_sha256;
  } else {
    const envelope = object(report.envelope);
    if (!envelope || envelope.status !== "policy_pass" ||
        !Array.isArray(envelope.entries) || envelope.entries.length === 0 ||
        envelope.entry_count !== envelope.entries.length ||
        !Array.isArray(envelope.non_soroban_operation_indices) || envelope.non_soroban_operation_indices.length !== 0 ||
        !Number.isSafeInteger(envelope.operation_count) || (envelope.operation_count as number) <= 0) {
      throw new GateError("INVALID_REPORT", "Passing envelope report must cover a nonempty Soroban authorization set");
    }
    const slots = new Set<string>();
    const coveredOperations = new Set<number>();
    for (const raw of envelope.entries) {
      const entry = object(raw);
      if (!entry || entry.status !== "policy_pass" || typeof entry.entry_xdr_sha256 !== "string" ||
          !SHA256.test(entry.entry_xdr_sha256) ||
          !Number.isSafeInteger(entry.operation_index) || (entry.operation_index as number) < 0 ||
          (entry.operation_index as number) >= (envelope.operation_count as number) ||
          !Number.isSafeInteger(entry.entry_index) || (entry.entry_index as number) < 0) {
        throw new GateError("INVALID_REPORT", "Envelope report contains an unapproved or invalid authorization slot");
      }
      const slot = `${entry.operation_index}:${entry.entry_index}`;
      if (slots.has(slot)) {
        throw new GateError("INVALID_REPORT", "Envelope report repeats an authorization slot");
      }
      slots.add(slot);
      coveredOperations.add(entry.operation_index as number);
    }
    if (coveredOperations.size !== envelope.operation_count) {
      throw new GateError("POLICY_REJECTED", "Every signing operation must have at least one approved authorization entry");
    }
    digest = envelope.envelope_xdr_sha256;
  }
  if (typeof digest !== "string" || !SHA256.test(digest)) {
    throw new GateError("INVALID_REPORT", "Passing report has no canonical SHA-256 digest");
  }
  return digest;
}

/**
 * Evaluate the checked object and bind the candidate about to cross the signer boundary.
 * The returned immutable base64 string is the only XDR that the adapter forwards.
 */
export function verifySigningXdr(
  config: GateConfig,
  kind: "entry" | "envelope",
  checkedXdr: string,
  candidateXdr: string = checkedXdr,
): VerifiedXdr {
  if (kind !== "entry" && kind !== "envelope") {
    throw new GateError("INVALID_CONFIGURATION", "Unsupported signing input kind");
  }
  const timeout = config.timeoutMs ?? 10_000;
  if (!config.binaryPath || !config.policyPath || config.policyPath === "-" ||
      !Number.isSafeInteger(timeout) || timeout <= 0 || timeout > 60_000) {
    throw new GateError("INVALID_CONFIGURATION", "A trusted checker, policy file and bounded timeout are required");
  }
  const checked = canonicalBase64(checkedXdr);
  const candidate = canonicalBase64(candidateXdr);
  const result = spawnSync(
    config.binaryPath,
    [kind === "entry" ? "check" : "check-tx", "-", "--policy", config.policyPath],
    { input: checked, encoding: "utf8", timeout, maxBuffer: 4 * 1024 * 1024, shell: false, windowsHide: true },
  );
  if (result.error || result.signal || result.status === null) {
    throw new GateError("CHECKER_ERROR", "AuthScope checker did not complete successfully", result.status);
  }
  let report: Record<string, unknown> | undefined;
  try {
    report = object(JSON.parse(result.stdout));
  } catch {
    throw new GateError("INVALID_REPORT", "AuthScope checker returned invalid JSON", result.status);
  }
  if (!report || report.schema_version !== 1) {
    throw new GateError("INVALID_REPORT", "Unsupported or malformed AuthScope report", result.status);
  }
  if (result.status !== 0 || report.status !== "policy_pass") {
    throw new GateError("POLICY_REJECTED", "AuthScope did not approve the signing input", result.status);
  }
  const digest = checkedReportDigest(report, kind);
  if (xdrDigest(checked) !== digest) {
    throw new GateError("REPORT_DIGEST_MISMATCH", "The checker digest does not match the checked XDR");
  }
  if (xdrDigest(candidate) !== digest) {
    throw new GateError("DIGEST_MISMATCH", "The signing candidate differs from the checked XDR");
  }
  return Object.freeze({ xdr: candidate, digest });
}
