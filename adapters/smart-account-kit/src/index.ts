import { xdr } from "@stellar/stellar-sdk";
import { canonicalBase64, GateError, verifySigningXdr, type GateConfig } from "@soroban-authscope/core";

export interface SmartAccountSignOptions {
  readonly contextRuleIds: readonly number[];
  readonly expiration?: number;
  readonly credentialId?: string;
}

/** Matches the base64 overload of SmartAccountKit.signAuthEntry. */
export interface SmartAccountSignApi {
  signAuthEntry(entry: string, options: { contextRuleIds: number[]; expiration?: number; credentialId?: string }): Promise<string>;
}

export interface SmartAccountSigningResult {
  readonly checkedDigest: string;
  readonly signedXdr: string;
}

function validU32(value: number): boolean {
  return Number.isInteger(value) && value >= 0 && value <= 0xffffffff;
}

function credentials(entry: xdr.SorobanAuthorizationEntry) {
  switch (entry.credentials.type) {
    case "sorobanCredentialsAddress":
      return entry.credentials.address;
    case "sorobanCredentialsAddressV2":
      return entry.credentials.addressV2;
    default:
      throw new GateError("INVALID_XDR", "Smart Account Kit sign-only requires address or address-v2 credentials");
  }
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  return Buffer.from(left).equals(Buffer.from(right));
}

function validateResult(checked: string, result: string, expiration?: number): string {
  try {
    const signed = canonicalBase64(result);
    const before = xdr.SorobanAuthorizationEntry.fromXDR(checked, "base64");
    const after = xdr.SorobanAuthorizationEntry.fromXDR(signed, "base64");
    const oldCredentials = credentials(before);
    const newCredentials = credentials(after);
    if (before.credentials.type !== after.credentials.type ||
        !equalBytes(before.rootInvocation.toXDR(), after.rootInvocation.toXDR()) ||
        !equalBytes(oldCredentials.address.toXDR(), newCredentials.address.toXDR()) ||
        oldCredentials.nonce.toString() !== newCredentials.nonce.toString() ||
        newCredentials.signature.type === "scvVoid" || newCredentials.signatureExpirationLedger === 0 ||
        (expiration !== undefined && newCredentials.signatureExpirationLedger !== expiration) ||
        (oldCredentials.signature.type !== "scvVoid" && oldCredentials.signatureExpirationLedger !== newCredentials.signatureExpirationLedger)) {
      throw new Error("Returned entry changed the checked authorization or expiration");
    }
    return signed;
  } catch {
    throw new GateError("SIGNER_RESPONSE_MISMATCH", "Smart account signer returned a changed or unsigned authorization entry");
  }
}

/** Node-side adapter for the low-level sign-only Smart Account Kit boundary. */
export function createSmartAccountAdapter(config: GateConfig, kit: SmartAccountSignApi) {
  const gate = Object.freeze({ ...config });
  return {
    async signAuthEntry(checkedXdr: string, options: SmartAccountSignOptions, candidateXdr = checkedXdr): Promise<SmartAccountSigningResult> {
      const { expiration, credentialId } = options;
      const contextRuleIds = Array.isArray(options.contextRuleIds) ? [...options.contextRuleIds] : [];
      if (contextRuleIds.length === 0 ||
          !contextRuleIds.every(validU32) || new Set(contextRuleIds).size !== contextRuleIds.length ||
          (expiration !== undefined && (!validU32(expiration) || expiration === 0)) ||
          (credentialId !== undefined && (typeof credentialId !== "string" || !credentialId.trim()))) {
        throw new GateError("INVALID_CONFIGURATION", "Explicit valid context rule IDs and signing options are required");
      }
      const approvedOptions = { contextRuleIds,
        ...(expiration !== undefined ? { expiration } : {}),
        ...(credentialId !== undefined ? { credentialId } : {}),
      };
      const verified = verifySigningXdr(gate, "entry", checkedXdr, candidateXdr);
      const entry = xdr.SorobanAuthorizationEntry.fromXDR(verified.xdr, "base64");
      const data = credentials(entry);
      if (data.address.type !== "scAddressTypeContract") {
        throw new GateError("INVALID_XDR", "Expected a smart account contract credential address");
      }
      if (data.signature.type !== "scvVoid" && expiration !== undefined && data.signatureExpirationLedger !== expiration) {
        throw new GateError("INVALID_CONFIGURATION", "Existing signatures bind a different expiration ledger");
      }
      const result = await kit.signAuthEntry(verified.xdr, approvedOptions);
      return { checkedDigest: verified.digest, signedXdr: validateResult(verified.xdr, result, expiration) };
    },
  };
}
