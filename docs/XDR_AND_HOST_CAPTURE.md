# XDR input and SDK capture

Use [inspect and check](CLI_GUIDE.md) with an extracted base64 `SorobanAuthorizationEntry`.

`host-capture` demonstrates how `soroban_sdk::Env::auths()` records the fixed router-to-vault test flow with `mock_all_auths()`. This demo projects the recording into the old JSON trace model and omits arguments and credential data. Its output is separate from the XDR policy workflow. See [evidence](EVIDENCE.md) for the non-mocked Stellar Asset Contract test.
