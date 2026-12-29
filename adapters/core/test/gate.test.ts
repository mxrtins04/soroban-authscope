import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  AUTHSCOPE_VERSION,
  canonicalBase64,
  GateError,
  readCheckerVersion,
  verifySigningXdr,
  xdrDigest,
} from "../src/index.js";

const root = fileURLToPath(new URL("../../../../", import.meta.url));
const config = { binaryPath: process.env.AUTHSCOPE_BIN ?? join(root, "target/debug/soroban-authscope"),
  policyPath: join(root, "examples/flagship/policy.json") };
const valid = readFileSync(join(root, "examples/flagship/router-swap.xdr.b64"), "utf8");
const wrong = readFileSync(join(root, "examples/flagship/wrong-recipient.xdr.b64"), "utf8");
const errorCode = (code: string) => (error: unknown) => error instanceof GateError && error.code === code;

test("uses the real Rust checker and binds the exact approved entry bytes", () => {
  assert.equal(readCheckerVersion(config.binaryPath), AUTHSCOPE_VERSION);
  const verified = verifySigningXdr(config, "entry", valid);
  assert.equal(verified.xdr, valid.trim());
  assert.equal(verified.digest, xdrDigest(valid));
  assert.ok(Object.isFrozen(verified));
  assert.throws(() => verifySigningXdr(config, "entry", wrong), errorCode("POLICY_REJECTED"));
  assert.throws(() => verifySigningXdr(config, "entry", valid, wrong), errorCode("DIGEST_MISMATCH"));
});

test("rejects malformed and oversized canonical input before invoking the checker", () => {
  for (const input of ["", "!!!", "Zg", "Zh==", "Z g==", "Zg===", "A".repeat(262_148)]) {
    assert.throws(() => canonicalBase64(input), errorCode("INVALID_XDR"));
  }
  assert.equal(canonicalBase64("Zg==\n"), "Zg==");
  assert.throws(() => verifySigningXdr({ ...config, binaryPath: "/no/such/checker" }, "entry", valid), errorCode("CHECKER_ERROR"));
  assert.throws(() => readCheckerVersion("/no/such/checker"), errorCode("CHECKER_ERROR"));
  assert.throws(() => readCheckerVersion("", 5_000), errorCode("INVALID_CONFIGURATION"));
  assert.throws(() => verifySigningXdr({ ...config, policyPath: "-" }, "entry", valid), errorCode("INVALID_CONFIGURATION"));
});

test("fails closed on bad checker JSON, nonzero status, invalid schema, missing or false digest and timeout", () => {
  const dir = mkdtempSync(join(tmpdir(), "authscope-checker-"));
  try {
    const binaryPath = join(dir, "checker");
    const check = (script: string, code: string, timeoutMs = 10_000) => {
      writeFileSync(binaryPath, `#!/usr/bin/env node\n${script}\n`, { mode: 0o700 });
      assert.throws(() => verifySigningXdr({ ...config, binaryPath, timeoutMs }, "entry", valid), errorCode(code));
    };
    check("console.log('not json')", "INVALID_REPORT");
    writeFileSync(binaryPath, "#!/usr/bin/env node\nconsole.log('unexpected-binary 0.2.0')\n", { mode: 0o700 });
    assert.throws(() => readCheckerVersion(binaryPath), errorCode("INVALID_REPORT"));
    check("console.log(JSON.stringify({schema_version:2,status:'policy_pass'}))", "INVALID_REPORT");
    check("console.log(JSON.stringify({schema_version:1,status:'policy_pass',findings:[]}))", "INVALID_REPORT");
    check("console.log(JSON.stringify({schema_version:1,status:'policy_pass',findings:[],entry_xdr_sha256:'0'.repeat(64)}))", "REPORT_DIGEST_MISMATCH");
    check(`console.log(JSON.stringify({schema_version:1,status:'policy_pass',findings:[],entry_xdr_sha256:'${xdrDigest(valid)}'}));process.exit(2)`, "POLICY_REJECTED");
    check("setTimeout(()=>{},5000)", "CHECKER_ERROR", 50);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
