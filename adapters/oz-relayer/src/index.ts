import { xdr } from "@stellar/stellar-sdk";
import { canonicalBase64, GateError, verifySigningXdr, type GateConfig } from "@soroban-authscope/core";

/** The structural subset of the OpenZeppelin RelayersApi client used by this adapter. */
export interface RelayerSignApi {
  signTransaction(relayerId: string, request: { unsigned_xdr: string }): Promise<{
    status: number;
    data: unknown;
  }>;
}

export interface RelayerSigningResult {
  readonly checkedDigest: string;
  readonly signedXdr: string;
  readonly signature: string;
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  return Buffer.from(left).equals(Buffer.from(right));
}

function transactionParts(encoded: string) {
  const envelope = xdr.TransactionEnvelope.fromXDR(encoded, "base64");
  switch (envelope.type) {
    case "envelopeTypeTx":
      return { type: envelope.type, body: envelope.v1.tx.toXDR(), signatures: envelope.v1.signatures };
    case "envelopeTypeTxFeeBump":
      return { type: envelope.type, body: envelope.feeBump.tx.toXDR(), signatures: envelope.feeBump.signatures };
    default:
      throw new GateError("INVALID_XDR", "Expected a TxV1 or TxFeeBump envelope");
  }
}

function verifyResponse(before: ReturnType<typeof transactionParts>, signed: string): string {
  try {
    const candidate = canonicalBase64(signed);
    const after = transactionParts(candidate);
    if (before.type !== after.type || !equalBytes(before.body, after.body) ||
        after.signatures.length <= before.signatures.length ||
        !before.signatures.every((sig, index) => equalBytes(sig.toXDR(), after.signatures[index]!.toXDR()))) {
      throw new Error("Envelope body or existing signatures changed, or no signature was added");
    }
    return candidate;
  } catch {
    throw new GateError("SIGNER_RESPONSE_MISMATCH", "Relayer did not return a signature appended to the approved envelope");
  }
}

/**
 * Gate the sign-only Relayer API request. The configured client and relayer ID are trusted
 * application configuration. This adapter never calls transaction submission endpoints.
 */
export function createRelayerAdapter(config: GateConfig, api: RelayerSignApi, relayerId: string) {
  if (typeof relayerId !== "string" || relayerId.trim().length === 0) {
    throw new GateError("INVALID_CONFIGURATION", "A configured relayer ID is required");
  }
  const gate = Object.freeze({ ...config });
  return {
    async signTransaction(checkedXdr: string, candidateXdr = checkedXdr): Promise<RelayerSigningResult> {
      const verified = verifySigningXdr(gate, "envelope", checkedXdr, candidateXdr);
      const before = transactionParts(verified.xdr);
      const response = await api.signTransaction(relayerId, { unsigned_xdr: verified.xdr });
      const payload = response.data as { success?: unknown; data?: { signedXdr?: unknown; signature?: unknown } } | null;
      if (response.status !== 200 || payload?.success !== true ||
          typeof payload.data?.signedXdr !== "string" || typeof payload.data.signature !== "string" || !payload.data.signature) {
        throw new GateError("SIGNER_RESPONSE_MISMATCH", "Relayer returned no successful Stellar signature response");
      }
      return { checkedDigest: verified.digest, signedXdr: verifyResponse(before, payload.data.signedXdr), signature: payload.data.signature };
    },
  };
}
