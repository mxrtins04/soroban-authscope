# Real XDR Decoding & Live Host `env.auths()` Capture

`soroban-authscope` verifies Soroban authorization trees from two real protocol sources:

1. **Base64 XDR `SorobanAuthorizationEntry` (`src/xdr_decoder.rs`):** Decodes real `stellar-xdr 28` authorization entries (such as those returned by `simulateTransaction`) directly into `InvocationNode` trees and evaluates depth/policy rules via `XdrAuthDecoder::verify_entry_base64`.
2. **Live Soroban Host `env.auths()` (`src/host_capture.rs`):** Executes a real multi-contract `DemoRouter -> DemoInnerVault` invocation inside `soroban-sdk 29`, captures the live host authorization tree, and validates nested sub-invocation policies via `HostAuthCapture::verify_live_router_capture`.
