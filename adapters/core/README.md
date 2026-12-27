# @soroban-authscope/core

Fail-closed Node.js policy check and signing byte binding. The caller supplies a trusted AuthScope executable and policy file.

```ts
import { verifySigningXdr } from "@soroban-authscope/core";

const bound = verifySigningXdr(
  { binaryPath: "/opt/bin/soroban-authscope", policyPath: "/etc/authscope/policy.json" },
  "entry",
  checkedEntryXdr,
  candidateEntryXdr,
);
// Forward bound.xdr to the signer; bound.digest identifies the checked bytes.
```

The checker process is invoked without a shell and with bounded input, output and execution time. Exit status, report schema, policy decision, and canonical SHA-256 must agree. Envelope checks also require an approved authorization entry for every operation and refuse classic operations. Any error throws `GateError` before a signing client is invoked. The binary and policy directory must be controlled by the application.
