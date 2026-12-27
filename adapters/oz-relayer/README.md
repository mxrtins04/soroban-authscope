# @soroban-authscope/oz-relayer

Gate the OpenZeppelin Relayer sign-only API before it is called. The adapter accepts the SDK's `RelayersApi` client. Configure its endpoint, network and credentials on the application side.

```ts
import { Configuration, RelayersApi } from "@openzeppelin/relayer-sdk";
import { createRelayerAdapter } from "@soroban-authscope/oz-relayer";

const api = new RelayersApi(new Configuration({
  basePath: trustedRelayerUrl,
  accessToken: trustedRelayerToken,
}));
const gate = createRelayerAdapter({
  binaryPath: "/opt/bin/soroban-authscope",
  policyPath: "/etc/authscope/treasury.json",
}, api, "stellar-treasury");
const result = await gate.signTransaction(checkedEnvelopeXdr, signingCandidateXdr);
```

The optional candidate defaults to the checked envelope. The adapter verifies `check-tx`, refuses operations without approved authorization entries, and forwards the verified base64 as `unsigned_xdr`. A successful response must preserve the envelope type, transaction body and existing signatures, with at least one appended signature. No submission endpoint is called. The returned signature is supplied by the configured relayer, and signer identity, network configuration and transaction runtime verification remain the caller's responsibility.

The integration test exercises the real `@openzeppelin/relayer-sdk@1.11.0` client and sign-transaction request path on loopback, with actual Ed25519 signatures produced by Stellar SDK 17.5.0. It covers both TxV1 and TxFeeBump, over-cap entries, classic-operation smuggling, empty-authorization operations, digest swaps and changed signing responses.

API reference: [OpenZeppelin Relayer sign transaction](https://docs.openzeppelin.com/relayer/api/signtransaction).
