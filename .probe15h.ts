import { Address, Credential, Hash32, TxOut, TxOutRef, UTxO, Value } from "@harmoniclabs/cardano-ledger-ts";
import { parseHydraProtocolParametersJson } from "./src/ledger/params.ts";
import { readFileSync } from "node:fs";
import { generateSigningKey, deriveParty } from "./src/crypto/hydraKeys.ts";
import { OnChainId } from "./src/tx/params.ts";
import { buildInitTx, emptyAccumulatorCommitment, emptyAccumulatorHash } from "./src/tx/init.ts";
import { headPolicyIdHex, mkHeadTokenScript, txInToHeadSeed } from "./src/tx/headId.ts";

const raw = readFileSync("/home/bakon/.hermes/cache/scratch/hydra-src/hydra-cluster/config/protocol-parameters.json","utf8");
const pp = parseHydraProtocolParametersJson(raw, { adjust: false });
console.log("pp utxoCost", pp.utxoCostPerByte, "fee", pp.txFeePerByte, pp.txFeeFixed);
const alice = deriveParty(generateSigningKey("alice"));
const bob = deriveParty(generateSigningKey("bob"));
const carol = deriveParty(generateSigningKey("zcarol"));
console.log("parties", alice.vkey, bob.vkey, carol.vkey);
const participants = [OnChainId.fromParty(alice), OnChainId.fromParty(bob), OnChainId.fromParty(carol)];
const params = { contestationPeriod: 4n, depositPeriod: 3600n * 1_000_000_000_000n, parties: [alice, bob, carol] };
const seed = new TxOutRef({ id: new Hash32("ab".repeat(32)), index: 0 });
console.log("headPolicy", headPolicyIdHex(seed), "headSeed", Buffer.from(txInToHeadSeed(seed)).toString());
console.log("empty commitment", Buffer.from(emptyAccumulatorCommitment()).toString("hex"), "hash", Buffer.from(emptyAccumulatorHash()).toString("hex"));
const pkh = new Uint8Array(28).fill(0x11);
const addr = Address.testnet(Credential.keyHash(pkh));
const seedUtxo = new UTxO({ utxoRef: seed, resolved: new TxOut({ address: addr, value: Value.lovelaces(5_000_000n) }) });
const fundRef = new TxOutRef({ id: new Hash32("cd".repeat(32)), index: 1 });
const fundUtxo = new UTxO({ utxoRef: fundRef, resolved: new TxOut({ address: addr, value: Value.lovelaces(50_000_000n) }) });
try {
  const res = buildInitTx({
    network: "testnet", protocolParams: pp, headParameters: params, seedTxIn: seed,
    participants, utxos: [seedUtxo, fundUtxo], changeAddress: addr,
  });
  console.log("built body", res.bodySize, "tx", res.txSize, "fee", res.fee, "overhead", res.headAdaOverhead, "change", res.changeLovelaces);
  console.log("exUnits", res.exUnits, "logs", res.scriptLogs.slice(0,5));
  console.log("datum cbor", Buffer.from(res.openDatumCbor).toString("hex").slice(0,200));
  console.log("redeemer cbor", Buffer.from(res.mintRedeemerCbor).toString("hex"));
  console.log("outputs", res.tx.body.outputs.map(o => ({ addr: o.address.toString().slice(0,20), lov: o.value.lovelaces.toString(), datum: o.datum?.constructor?.name })));
} catch(e) {
  console.error("ERR", e);
}
