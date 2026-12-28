// Read public Testnet receipts and record an unsigned simulation. No signing keys are used.
import { createHash } from "node:crypto";
import { Address, BASE_FEE, Contract, Networks, rpc, StrKey, TransactionBuilder, xdr } from "@stellar/stellar-sdk";

const endpoint = "https://soroban-testnet.stellar.org";
const sac = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
const [sender, source, destination, ...hashes] = process.argv.slice(2);
if (!sender || !source || !destination || sender === source || hashes.length === 0 ||
    !StrKey.isValidEd25519PublicKey(sender) || !StrKey.isValidEd25519PublicKey(source) ||
    !StrKey.isValidContract(destination) || hashes.some(hash => !/^[0-9a-f]{64}$/.test(hash))) {
  throw new Error("usage: node capture-testnet-auth.mjs SENDER SOURCE DESTINATION_CONTRACT TX_HASH [TX_HASH ...]");
}
const server = new rpc.Server(endpoint);
const sha256 = bytes => createHash("sha256").update(bytes).digest("hex");
const base64 = bytes => Buffer.from(bytes).toString("base64");
const network = await server.getNetwork();
const version = await server.getVersionInfo();
if (network.passphrase !== Networks.TESTNET || Number(network.protocolVersion) !== 30) {
  throw new Error("expected active Protocol 30 on public Testnet");
}
const ledgers = new Map();
async function recordLedger(sequence) {
  if (ledgers.has(sequence)) return;
  const response = await server.getLedgers({startLedger: sequence, pagination: {limit: 1}});
  const item = response.ledgers[0];
  if (!item || item.sequence !== sequence || item.headerXdr.header.ledgerVersion !== 30 ||
      item.headerXdr.header.ledgerSeq !== sequence || sha256(item.headerXdr.header.toXdr()) !== item.hash) {
    throw new Error(`missing or inconsistent Protocol 30 ledger header ${sequence}`);
  }
  ledgers.set(sequence, {sequence, hash: item.hash, header_xdr: base64(item.headerXdr.toXdr())});
}

function sanitizeEntry(entry) {
  const original = entry.credentials;
  let credentials;
  if (original.type === "sorobanCredentialsSourceAccount") {
    credentials = original;
  } else if (original.type === "sorobanCredentialsAddressV2" || original.type === "sorobanCredentialsAddress") {
    const address = original.type === "sorobanCredentialsAddressV2" ? original.addressV2 : original.address;
    const unsigned = new xdr.SorobanAddressCredentials({
      address: address.address, nonce: address.nonce,
      signatureExpirationLedger: address.signatureExpirationLedger, signature: xdr.ScVal.scvVoid(),
    });
    credentials = original.type === "sorobanCredentialsAddressV2"
      ? xdr.SorobanCredentials.sorobanCredentialsAddressV2(unsigned)
      : xdr.SorobanCredentials.sorobanCredentialsAddress(unsigned);
  } else {
    throw new Error(`unsupported capture credential ${original.type}`);
  }
  return new xdr.SorobanAuthorizationEntry({credentials, rootInvocation: entry.rootInvocation});
}

function recordEntry(original, operationIndex, entryIndex) {
  const entry = sanitizeEntry(original);
  const call = entry.rootInvocation.function;
  if (call.type !== "sorobanAuthorizedFunctionTypeContractFn") throw new Error("expected contract invocation");
  const originalDigest = sha256(original.toXdr());
  const sanitizedDigest = sha256(entry.toXdr());
  return {
    operation_index: operationIndex, entry_index: entryIndex,
    original_entry_sha256: originalDigest, entry_sha256: sanitizedDigest,
    signature_removed: originalDigest !== sanitizedDigest,
    entry_xdr: base64(entry.toXdr()), credential: entry.credentials.type,
    root_contract: Address.fromScAddress(call.contractFn.contractAddress).toString(),
    root_function: call.contractFn.functionName.toString(),
    root_children: entry.rootInvocation.subInvocations.length,
  };
}

async function wasmObservation(contract) {
  const response = await server.getLedgerEntries(new Contract(contract).getFootprint());
  await recordLedger(response.latestLedger);
  const instance = response.entries[0];
  const data = instance?.val;
  const val = data?.type === "contractData" ? data.contractData.val : null;
  if (val?.type !== "scvContractInstance" || val.instance.executable.type !== "contractExecutableWasm") {
    throw new Error(`expected deployed WASM at ${contract}`);
  }
  const hash = Buffer.from(val.instance.executable.wasmHash.toXdr()).toString("hex");
  const wasm = await server.getContractWasmByHash(hash, "hex");
  const sections = WebAssembly.Module.customSections(new WebAssembly.Module(wasm), "contractenvmetav0");
  if (sha256(wasm) !== hash || sections.length !== 1) throw new Error("WASM hash or metadata mismatch");
  const meta = new Uint8Array(sections[0]);
  const decoded = xdr.ScEnvMetaEntry.fromXdr(meta);
  if (decoded.interfaceVersion.protocol !== 30 || decoded.interfaceVersion.preRelease !== 0) {
    throw new Error("compiled contract does not declare released Protocol 30");
  }
  return {contract, wasm_sha256: hash, wasm_bytes: wasm.length, env_meta_xdr: base64(meta),
    observed_ledger: response.latestLedger, instance_last_modified_ledger: instance.lastModifiedLedgerSeq};
}

const transactions = [];
for (const hash of hashes) {
  const result = await server.getTransaction(hash);
  if (result.status !== "SUCCESS") throw new Error(`transaction not successful: ${hash}`);
  await recordLedger(result.ledger);
  const outer = TransactionBuilder.fromXDR(result.envelopeXdr, Networks.TESTNET);
  const tx = "innerTransaction" in outer ? outer.innerTransaction : outer;
  const entries = [];
  const contracts = new Map();
  for (const [opIndex, op] of tx.operations.entries()) {
    if (op.type !== "invokeHostFunction") continue;
    for (const [entryIndex, entry] of (op.auth ?? []).entries()) {
      const recorded = recordEntry(entry, opIndex, entryIndex);
      entries.push(recorded);
      if (!contracts.has(recorded.root_contract)) contracts.set(recorded.root_contract, await wasmObservation(recorded.root_contract));
    }
  }
  if (entries.length === 0) throw new Error(`no authorizations for ${hash}`);
  transactions.push({transaction_hash: hash, ledger_sequence: result.ledger,
    transaction_status: result.status, contracts: [...contracts.values()], entries});
}

const muxed = Buffer.alloc(40);
muxed.set(StrKey.decodeContract(destination));
muxed.writeBigUInt64BE(0xffff_ffff_ffff_ffffn, 32);
const recipient = Address.muxedContract(muxed);
const unsigned = new TransactionBuilder(await server.getAccount(source), {fee: BASE_FEE, networkPassphrase: Networks.TESTNET})
  .addOperation(new Contract(sac).call("transfer", Address.fromString(sender).toScVal(), recipient.toScVal(),
    xdr.ScVal.scvI128(new xdr.Int128Parts({hi: 0n, lo: 1n}))))
  .setTimeout(60).build();
const simulation = await server.simulateTransaction(unsigned, undefined, "record", true);
if (rpc.Api.isSimulationError(simulation) || rpc.Api.isSimulationRestore(simulation) ||
    !rpc.Api.isSimulationSuccess(simulation) || !simulation.result?.auth.length) {
  throw new Error("unsigned CAP-0084 simulation did not return authorization entries");
}
await recordLedger(simulation.latestLedger);
const simulationEntries = simulation.result.auth.map((entry, index) => recordEntry(entry, 0, index));
if (simulationEntries.some(entry => entry.signature_removed)) throw new Error("simulation returned signed credentials");
console.log(JSON.stringify({schema_version: 1, captured_at_utc: new Date().toISOString(), rpc_url: endpoint,
  network_passphrase: network.passphrase, rpc_version: version.version, captive_core_version: version.captiveCoreVersion,
  ledger_headers: [...ledgers.values()].sort((a, b) => a.sequence - b.sequence), transactions,
  simulation: {ledger_sequence: simulation.latestLedger, auth_mode: "record", contract: sac,
    from: sender, source, recipient: recipient.toString(), amount: "1", unsigned_envelope_xdr: unsigned.toXDR(),
    return_value_xdr: base64(simulation.result.retval.toXdr()), entries: simulationEntries}}, null, 2));
