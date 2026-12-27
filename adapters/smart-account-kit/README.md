# @soroban-authscope/smart-account-kit

Gate a single Smart Account Kit authorization entry at its base64 `signAuthEntry` boundary. The supplied kit client is already configured for the intended wallet and network.

```ts
import { createSmartAccountAdapter } from "@soroban-authscope/smart-account-kit";

const gate = createSmartAccountAdapter({
  binaryPath: "/opt/bin/soroban-authscope",
  policyPath: "/etc/authscope/payment.json",
}, kit);
const result = await gate.signAuthEntry(checkedEntryXdr, {
  contextRuleIds: [approvedRuleId],
  expiration: approvedExpirationLedger,
}, signingCandidateXdr);
```

For a headless caller the same interface accepts a closure around `signAuthEntryWithSigners`:

```ts
import type { SmartAccountSignApi } from "@soroban-authscope/smart-account-kit";
import { signAuthEntryWithSigners } from "smart-account-kit";

const client: SmartAccountSignApi = {
  signAuthEntry: (entry, options) => signAuthEntryWithSigners(entry, trustedSigners, {
    networkPassphrase: trustedNetworkPassphrase,
    authDigestScheme: verifiedWalletDigestScheme,
    contextRuleIds: options.contextRuleIds,
    ...(options.expiration === undefined ? {} : { expiration: options.expiration }),
  }),
};
```

Context rule IDs are explicit, validated and copied before the asynchronous call. The signer receives the exact base64 entry approved by AuthScope. The returned authorization must retain the invocation, credential variant, wallet address and nonce; a signature and valid expiration must be present. Only contract address and address-v2 credentials are enabled here, matching the current Kit sign-only flow. Delegated-credential signing, administrative actions and browser-native policy evaluation are outside this Node adapter.

The Rust XDR policy digest does not authenticate the network passphrase, selected context rule IDs, wallet code hash or signing expiry options. Those are approved by the application and the Kit uses its own signature digest scheme. The integration test invokes the real Smart Account Kit 0.11.1 Ed25519 signing helper, verifies the resulting digest and signature locally, and confirms rejected requests never call it.

API reference: [Smart Account Kit base64 signing boundary](https://github.com/stellar/smart-account-kit#cross-sdk-and-base64-xdr-auth-entries).
