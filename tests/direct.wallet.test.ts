/**
 * Slice 40 — TinyWallet acceptance tests.
 *
 * Fixtures are deterministic and built from canonical cardano-ledger-ts classes
 * (same approach as slices 15-19/39):
 *  - devnet Conway protocol parameters fixture (HEX_PPARAMS from slice 38)
 *    decoded via `decodeProtocolParametersResult` -> `protocolParametersFromLsq`
 *    / `txBuilderParamsFromLsq` (params from LSQ);
 *  - deterministic wallet key (seed 0x11*32) + synthetic UTxOs;
 *  - golden selection / change / collateral / fee fixtures:
 *      * self-transfer 2 ADA from a 10 ADA UTxO: fee 165853, change 7834147
 *        (buildooor 0.3.0 tx: 2 ADA output + change; signed CBOR 234 bytes);
 *      * coverFee_ partial tx (input 10 ADA, output 2 ADA): fee 167437, change
 *        7832563, collateralInputs = fuel UTxO (largest ADA-only), 2 outputs;
 *      * collateral selection at fee 165853 (150% -> required 248780): 5 ADA
 *        collateral UTxO returns 4751220, totCollateral = 248780;
 *  - applyTxs Phase2Valid (inputs -> outputs) and Phase2Invalid
 *    (collateralInputs -> collateralReturn at outputs.length), block decode,
 *    rollback snapshots;
 *  - LocalTxSubmission mapping (Accept / Reject / era mismatch RebuildRequired)
 *    over the slice-38 FakeSocket transport, using the signed tx CBOR bytes;
 *  - smoke CLI named skip when N2C_SOCKET is absent.
 */
import { describe, expect, test } from "bun:test";
import { join } from "node:path";
import {
  Address,
  ConwayBlock,
  ConwayHeader,
  ConwayHeaderBody,
  ConwayTx,
  ConwayTxBody,
  ConwayTxOut,
  ConwayTxWitnessSet,
  ConwayUTxO,
  Credential,
  Hash32,
  PoolOperationalCert,
  ProtocolVersion,
  Tx,
  TxBody,
  TxOut,
  TxOutRef,
  TxWitnessSet,
  UTxO,
  Value,
  VrfCert,
} from "@harmoniclabs/cardano-ledger-ts";
import { Cbor, CborArray, CborText, CborUInt } from "@harmoniclabs/cbor";
import { blake2b_224, verifyEd25519Signature_sync } from "@harmoniclabs/crypto";
import { MiniProtocol, wrapMultiplexerMessage } from "@harmoniclabs/ouroboros-miniprotocols-ts";

import { bytesToHex, hexToBytes } from "../src/crypto/hydraKeys";
import {
  N2cClient,
  decodeLocalTxSubmitMessage,
  decodeLsqResultMessage,
  decodeProtocolParametersResult,
  encodeLocalTxSubmit,
  type N2cTransport,
} from "../src/chain/direct/n2c";
import {
  TinyWallet,
  applyTxs,
  attachCollateral,
  buildWalletPayment,
  collateralRequiredLovelace,
  coverFeeTx,
  coverFeeTxOrThrow,
  decodeWalletBlockTxs,
  deriveWalletKeyPair,
  executionUnitsFee,
  findFuelUTxO,
  findLargestUTxO,
  isAdaOnlyUTxO,
  protocolParametersFromLsq,
  selectCollateral,
  selectInputs,
  submitWalletTx,
  trySelectInputs,
  txBuilderParamsFromLsq,
  utxoKey,
  walletAddress,
  walletUTxOMap,
  WalletError,
  type WalletBuildResult,
} from "../src/chain/direct/wallet";
import { chainPointSlot } from "../src/headLogic/types";

// ---------------------------------------------------------------------------
// Deterministic fixture constants
// ---------------------------------------------------------------------------

// Slice-38 devnet Conway pparams fixture (31 fields: fee 44/155381, coins 4310,
// maxTxSize 16384, collateralPercentage 150, maxCollateralInputs 3, ...).
const HEX_PPARAMS =
  "820481981f182c1a00025ef51a0001000019400019044c0000121864d81e820001d81e82010ad81e82010a820b00001910d6a2009f1a0003236119032c01011903e819023b00011903e8195e7104011903e818201a0001ca761928eb041959d818641959d818641959d818641959d818641959d818641959d81864186418641959d81864194c5118201a0002acfa182019b551041a000363151901ff00011a00015c3518201a000797751936f404021a0002ff941a0006ea7818dc0001011903e8196ff604021a0003bd081a00034ec5183e011a00102e0f19312a011a00032e801901a5011a0002da781903e819cf06011a00013a34182019a8f118201903e818201a00013aac0119e143041903e80a1a00030219189c011a00030219189c011a0003207c1901d9011a000330001901ff0119ccf3182019fd40182019ffd5182019581e18201940b318201a00012adf18201a0002ff941a0006ea7818dc0001011a00010f92192da7000119eabb18201a0002ff941a0006ea7818dc0001011a0002ff941a0006ea7818dc0001011a000c504e197712041a001d6af61a0001425b041a00040c660004001a00014fab18201a0003236119032c010119a0de18201a00033d7618201979f41820197fb8182019a95d1820197df718201995aa18201a0374f693194a1f0aff029f1a000189b41901a401011903e818ad00011903e819ea350401192baf18201a000312591920a404193e801864193e801864193e801864193e801864193e801864193e80186418641864193e8018641a000170a718201a00020782182019f016041a0001194a18b2000119568718201a0001643519030104021a00014f581a0001e143191c893903831906b419022518391a00014f580001011903e819a7a90402195fe419733a1826011a000db464196a8f0119ca3f19022e011999101903e819ecb2011a00022a4718201a000144ce1820193bc318201a0001291101193371041956540a197147184a01197147184a0119a9151902280119aecd19021d0119843c18201a00010a9618201a00011aaa1820191c4b1820191cdf1820192d1a18201a00014f581a0001e143191c893903831906b419022518391a00014f5800011a0001614219020700011a000122c118201a00014f581a0001e143191c893903831906b419022518391a00014f580001011a00014f581a0001e143191c893903831906b419022518391a00014f5800011a000e94721a0003414000021a0004213c19583c041a00163cad19fc3604194ff30104001a00022aa818201a000189b41901a401011a00013eff182019e86a1820194eae182019600c1820195108182019654d182019602f18201a0290f1e70a1a032e93af1937fd0a1a0298e40b1966c40a193e801864193e8018641a000eaf1f121a002a6e06061a0006be98011a0321aac7190eac121a00041699121a048e466e1922a4121a0327ec9a121a001e743c18241a0031410f0c1a000dbf9e011a09f2f6d31910d318241a0004578218241a096e44021967b518241a0473cee818241a13e62472011a0f23d40118481a00212c5618481a0022814619fc3b041a00032b00192076041a0013be0419702c183f00011a000f59d919aa6718fb0001ff82d81e82190241192710d81e821902d11a00989680821a00d59f801b00000002540be400821a03b20b801b00000009502f900019138818960385d81e8218331864d81e8218331864d81e8218331864d81e8218331864d81e82183318648ad81e8218431864d81e8218431864d81e820305d81e820304d81e820305d81e8218431864d81e8218431864d81e8218431864d81e820304d81e8218431864071892061b000000174876e8001a1dcd650014d81e820f01";

const WALLET_SEED_HEX = "11".repeat(32);
const WALLET_KEYPAIR = deriveWalletKeyPair(hexToBytes(WALLET_SEED_HEX));
const WALLET_ADDR = walletAddress("testnet", WALLET_KEYPAIR.keyHash);
const OTHER_ADDR = Address.testnet(Credential.keyHash(new Uint8Array(28).fill(0x22)));
const TOKEN_POLICY = new Uint8Array(28).fill(0x44);
const TOKEN_NAME = new TextEncoder().encode("TOK");

const GOLDEN_SELF_TRANSFER = {
  amountLovelaces: 2_000_000n,
  fee: 165_853n,
  changeLovelaces: 7_834_147n,
  inputsTotal: 10_000_000n,
  signedSize: 234,
} as const;

const GOLDEN_COVER_FEE = {
  fee: 167_437n,
  changeLovelaces: 7_832_563n,
  outputs: [2_000_000n, 7_832_563n],
  txSize: 167,
} as const;

const GOLDEN_COLLATERAL = {
  fee: 165_853n,
  requiredLovelaces: 248_780n,
  collateralTotal: 5_000_000n,
  returnLovelaces: 4_751_220n,
} as const;

// Decode LSQ pparams fixture once (params from LSQ path).
const PP_ANSWER = decodeProtocolParametersResult(
  decodeLsqResultMessage(hexToBytes(HEX_PPARAMS)),
  6,
);
const PP = protocolParametersFromLsq(PP_ANSWER);
const BUILDER_PP = txBuilderParamsFromLsq(PP_ANSWER);

const fromHex = (hex: string): Uint8Array => hexToBytes(hex);
const toHex = (bytes: Uint8Array): string => bytesToHex(bytes);

function mkUtxo(
  idFill: string,
  index: number,
  lovelaces: bigint,
  address: Address = WALLET_ADDR,
  token?: { readonly qty: bigint },
): UTxO {
  const ref = new TxOutRef({ id: new Hash32(idFill.repeat(32)), index });
  const value =
    token === undefined
      ? Value.lovelaces(lovelaces)
      : Value.add(
          Value.lovelaces(lovelaces),
          Value.singleAsset(TOKEN_POLICY, TOKEN_NAME, token.qty),
        );
  return new UTxO({
    utxoRef: ref,
    resolved: new TxOut({ address, value }),
  });
}

const U_A = mkUtxo("aa", 0, 10_000_000n);
const U_B = mkUtxo("bb", 1, 5_000_000n);
const U_TOKEN = mkUtxo("cc", 0, 20_000_000n, WALLET_ADDR, { qty: 5n });
const U_SMALL = mkUtxo("dd", 0, 248_900n);

function pointOf(slot: bigint, fill: number) {
  return { kind: "ChainPoint" as const, slot, hash: new Uint8Array(32).fill(fill) };
}

function makeConwayHeader(slot: bigint, blockNumber: bigint): ConwayHeader {
  const body = new ConwayHeaderBody({
    blockNumber,
    slot,
    prevHash: new Uint8Array(32).fill(0),
    issuerPubKey: new Uint8Array(32).fill(1),
    vrfPubKey: new Uint8Array(32).fill(2),
    vrfResult: new VrfCert({
      proofHash: new Uint8Array(64).fill(3),
      proof: new Uint8Array(80).fill(4),
    } as never),
    blockBodySize: 100,
    blockBodyHash: new Uint8Array(32).fill(5),
    opCert: new PoolOperationalCert({
      kesPubKey: new Uint8Array(32).fill(6),
      sequenceNumber: 0n,
      kesPeriod: 0n,
      signature: new Uint8Array(64).fill(7),
    }),
    protocolVersion: new ProtocolVersion({ major: 11, minor: 0 }),
  });
  return new ConwayHeader({ body, kesSignature: new Uint8Array(448).fill(8) });
}

function conwayBlockBytesAt(
  txs: readonly ConwayTx[],
  slot: bigint,
  blockNumber: bigint,
  invalid: readonly number[] = [],
): Uint8Array {
  const block = new ConwayBlock({
    header: makeConwayHeader(slot, blockNumber),
    transactionBodies: txs.map((tx) => tx.body),
    transactionWitnessSets: txs.map((tx) => tx.witnesses),
    auxiliaryDataSet: {},
    invalidTransactions: [...invalid],
  } as never);
  return new Uint8Array(block.toCborBytes());
}

function conwayTx(
  inputs: readonly UTxO[],
  outputs: readonly { readonly out: TxOut; readonly wallet?: boolean }[],
  options: {
    readonly fee?: bigint;
    readonly isScriptValid?: boolean;
    readonly collateralInputs?: readonly UTxO[];
    readonly collateralReturn?: TxOut;
    readonly totCollateral?: bigint;
  } = {},
): ConwayTx {
  const body = new ConwayTxBody({
    inputs: inputs.map(
      (utxo) => new ConwayUTxO({ utxoRef: utxo.utxoRef, resolved: utxo.resolved as never }),
    ) as never,
    outputs: outputs.map(({ out }) => new ConwayTxOut({ address: out.address, value: out.value } as never)) as never,
    fee: options.fee ?? 0n,
    ...(options.collateralInputs !== undefined
      ? {
          collateralInputs: options.collateralInputs.map(
            (utxo) => new ConwayUTxO({ utxoRef: utxo.utxoRef, resolved: utxo.resolved as never }),
          ) as never,
        }
      : {}),
    ...(options.collateralReturn !== undefined
      ? {
          collateralReturn: new ConwayTxOut({
            address: options.collateralReturn.address,
            value: options.collateralReturn.value,
          } as never),
        }
      : {}),
    ...(options.totCollateral !== undefined ? { totCollateral: options.totCollateral } : {}),
  } as never);
  return new ConwayTx({
    body,
    witnesses: new ConwayTxWitnessSet({}),
    isScriptValid: options.isScriptValid ?? true,
  } as never);
}

function out(lovelaces: bigint, address: Address = WALLET_ADDR): { out: TxOut } {
  return { out: new TxOut({ address, value: Value.lovelaces(lovelaces) }) };
}

let goldenBuildCache: WalletBuildResult | null = null;

function goldenBuild(): WalletBuildResult {
  if (goldenBuildCache !== null) return goldenBuildCache;
  const wallet = new TinyWallet({
    network: "testnet",
    signingKey: hexToBytes(WALLET_SEED_HEX),
    initialUtxos: [U_A],
  });
  goldenBuildCache = buildWalletPayment({
    wallet,
    to: WALLET_ADDR,
    amountLovelaces: GOLDEN_SELF_TRANSFER.amountLovelaces,
    protocolParams: PP,
  });
  return goldenBuildCache;
}

// ---------------------------------------------------------------------------
// Fake in-memory node-to-client transport (LocalTxSubmission fixture)
// ---------------------------------------------------------------------------

class FakeEmitter {
  private readonly listeners = new Map<string, Array<(...args: any[]) => void>>();

  on(event: string, listener: (...args: any[]) => void): this {
    const list = this.listeners.get(event);
    if (list === undefined) this.listeners.set(event, [listener]);
    else list.push(listener);
    return this;
  }

  removeListener(event: string, listener: (...args: any[]) => void): this {
    const list = this.listeners.get(event);
    if (list !== undefined) {
      const idx = list.indexOf(listener);
      if (idx >= 0) list.splice(idx, 1);
    }
    return this;
  }

  protected emitLocal(event: string, ...args: any[]): void {
    const list = this.listeners.get(event);
    if (list === undefined) return;
    for (const listener of [...list]) listener(...args);
  }
}

class FakeSocket extends FakeEmitter implements N2cTransport {
  destroyed = false;
  connecting = false;
  pending = false;
  onFrame: (proto: number, payload: Uint8Array) => void = () => undefined;

  address(): unknown {
    return {};
  }

  write(buffer: Uint8Array | string): unknown {
    if (typeof buffer === "string") throw new Error("FakeSocket: expected binary mux frame");
    if (buffer.length < 8) throw new Error("FakeSocket: short mux header");
    const dv = new DataView(buffer.buffer, buffer.byteOffset, 8);
    const proto = dv.getUint16(4) & 0x7fff;
    const length = dv.getUint16(6);
    const payload = buffer.slice(8, 8 + length);
    this.onFrame(proto, payload);
    return true;
  }

  end(): unknown {
    this.destroyed = true;
    return this;
  }

  sendFromServer(proto: MiniProtocol, payload: Uint8Array): void {
    const frame = wrapMultiplexerMessage(payload, { protocol: proto, hasAgency: false });
    this.emitLocal("data", frame);
  }

  closeFromServer(): void {
    this.destroyed = true;
    this.emitLocal("close", false);
  }
}

const P_HANDSHAKE = MiniProtocol.Handshake;
const P_TX_SUBMIT = MiniProtocol.LocalTxSubmission;
const HEX_ACCEPT_42 = "830119801382182af4";
const HEX_TX_ACCEPT = "8101";
const HEX_TX_REJECT_APPLY = "820281820680";

function makeFakeNode(
  onProto?: (proto: number, payload: Uint8Array, socket: FakeSocket) => boolean,
): FakeSocket {
  const fake = new FakeSocket();
  fake.onFrame = (proto, payload) => {
    if (proto === P_HANDSHAKE) {
      fake.sendFromServer(P_HANDSHAKE, fromHex(HEX_ACCEPT_42));
      return;
    }
    if (onProto !== undefined && onProto(proto, payload, fake)) return;
  };
  return fake;
}

async function connectFake(fake: FakeSocket, networkMagic = 42): Promise<N2cClient> {
  return N2cClient.connect({
    networkMagic,
    timeoutMs: 1500,
    connect: () => fake,
  });
}

// ---------------------------------------------------------------------------
// 1. LSQ pparams fixture -> builder params
// ---------------------------------------------------------------------------

describe("TinyWallet LSQ protocol parameters", () => {
  test("devnet pparams fixture converts to ledger + buildooor params", () => {
    expect(PP_ANSWER.fieldCount).toBe(31);
    expect(BUILDER_PP.txFeePerByte).toBe(44n);
    expect(BUILDER_PP.txFeeFixed).toBe(155_381n);
    expect(BUILDER_PP.utxoCostPerByte).toBe(4310n);
    expect(BUILDER_PP.maxTxSize).toBe(16_384n);
    expect(BUILDER_PP.collateralPercentage).toBe(150n);
    expect(BUILDER_PP.maxCollateralInputs).toBe(3n);
    expect(PP.utxoCostPerByte).toBe(4310n);
    expect(PP.protocolVersion).toEqual({ major: 11, minor: 0 });
  });

  test("executionUnitsFee computes ceil(mem*priceMem) + ceil(steps*priceSteps)", () => {
    const withPrices = {
      ...PP,
      executionUnitPrices: [
        { num: 1n, den: 100n },
        { num: 3n, den: 100n },
      ],
    } as typeof PP;
    const fee = executionUnitsFee(withPrices, [
      { execUnits: { mem: 101n, cpu: 10n } },
    ]);
    // ceil(101/100) = 2, ceil(30/100) = 1
    expect(fee).toBe(3n);
  });
});

// ---------------------------------------------------------------------------
// 2. Selection / change / collateral / fee goldens
// ---------------------------------------------------------------------------

describe("TinyWallet coin selection, collateral and change goldens", () => {
  test("buildWalletPayment golden: fee, change and signed tx CBOR", () => {
    const built = goldenBuild();
    expect(built.fee).toBe(GOLDEN_SELF_TRANSFER.fee);
    expect(built.changeLovelaces).toBe(GOLDEN_SELF_TRANSFER.changeLovelaces);
    expect(built.outputs.map((o) => o.value.lovelaces)).toEqual([
      GOLDEN_SELF_TRANSFER.amountLovelaces,
      GOLDEN_SELF_TRANSFER.changeLovelaces,
    ]);
    expect(built.outputs[1]!.address.toString()).toBe(WALLET_ADDR.toString());
    expect(built.txSize).toBe(GOLDEN_SELF_TRANSFER.signedSize);
    expect(built.txBytes.length).toBe(GOLDEN_SELF_TRANSFER.signedSize);
    expect(built.inputs.map((u) => utxoKey(u.utxoRef))).toEqual([utxoKey(U_A.utxoRef)]);
    expect(built.tx.body.fee).toBe(GOLDEN_SELF_TRANSFER.fee);
    // Signed tx byte-encodes and round-trips to the same body hash.
    const decoded = Tx.fromCbor(built.txBytes);
    expect(toHex(decoded.body.hash.toBuffer())).toBe(toHex(built.txId));
    expect(decoded.witnesses.vkeyWitnesses?.length).toBe(1);
    // Witness vkey hash = blake2b_224(vkey), signature verifies body hash.
    const witness = built.signedTx.witnesses.vkeyWitnesses?.[0];
    expect(witness).toBeDefined();
    if (witness === undefined) throw new Error("missing witness");
    expect(toHex(blake2b_224(witness.vkey.toBuffer()))).toBe(
      toHex(WALLET_KEYPAIR.keyHash),
    );
    expect(
      verifyEd25519Signature_sync(
        witness.signature.toBuffer(),
        built.signedTx.body.hash.toBuffer(),
        WALLET_KEYPAIR.verificationKey,
      ),
    ).toBe(true);
  });

  test("selectInputs deterministic golden: ADA-only preference, totals and remaining", () => {
    const selection = selectInputs([U_A, U_B], 12_000_000n);
    expect(selection.selected.map((u) => utxoKey(u.utxoRef))).toEqual([
      utxoKey(U_A.utxoRef),
      utxoKey(U_B.utxoRef),
    ]);
    expect(selection.totalLovelaces).toBe(15_000_000n);
    expect(selection.remainingLovelaces).toBe(3_000_000n);
    expect(selection.requiredLovelaces).toBe(12_000_000n);

    // ADA-only UTxO is preferred over a larger token-bearing UTxO.
    const preferred = selectInputs([U_TOKEN, U_B], 4_000_000n);
    expect(preferred.selected.map((u) => utxoKey(u.utxoRef))).toEqual([utxoKey(U_B.utxoRef)]);
    expect(preferred.totalLovelaces).toBe(5_000_000n);
    expect(isAdaOnlyUTxO(U_TOKEN)).toBe(false);
    expect(findFuelUTxO([U_TOKEN, U_B])?.utxoRef.toString()).toBe(U_B.utxoRef.toString());
    // Largest UTxO overall is the 20 ADA token UTxO.
    expect(findLargestUTxO([U_TOKEN, U_B])?.utxoRef.toString()).toBe(U_TOKEN.utxoRef.toString());
  });

  test("selection fails clean when funds insufficient (typed error, no negative change)", () => {
    const thrown = (() => {
      try {
        selectInputs([U_A, U_B], 20_000_000n);
        return null;
      } catch (err) {
        return err;
      }
    })();
    expect(thrown).toBeInstanceOf(WalletError);
    const err = thrown as WalletError;
    expect(err.code).toBe("insufficient_funds");
    expect(err.details.required).toBe(20_000_000n);
    expect(err.details.available).toBe(15_000_000n);

    const result = trySelectInputs([U_A, U_B], 20_000_000n);
    expect(result.ok).toBe(false);
    if (result.ok) throw new Error("expected failure");
    expect(result.error.code).toBe("insufficient_funds");
    expect(result.error.details.available).toBe(15_000_000n);

    // buildWalletPayment with amount above funds fails cleanly too.
    const wallet = new TinyWallet({
      network: "testnet",
      signingKey: hexToBytes(WALLET_SEED_HEX),
      initialUtxos: [U_A],
    });
    expect(() =>
      buildWalletPayment({
        wallet,
        to: WALLET_ADDR,
        amountLovelaces: 11_000_000n,
        protocolParams: PP,
      }),
    ).toThrow(WalletError);
  });

  test("collateral selection golden: ADA-only, distinct, collateral return + totCollateral", () => {
    const required = collateralRequiredLovelace(GOLDEN_COLLATERAL.fee, 150n);
    expect(required).toBe(GOLDEN_COLLATERAL.requiredLovelaces);

    const selection = selectCollateral([U_A, U_B], WALLET_ADDR, GOLDEN_COLLATERAL.fee, PP, {
      excludeKeys: [utxoKey(U_A.utxoRef)],
    });
    expect(selection.collateral.map((u) => utxoKey(u.utxoRef))).toEqual([
      utxoKey(U_B.utxoRef),
    ]);
    expect(selection.collateral.length).toBe(1);
    expect(selection.totalLovelaces).toBe(GOLDEN_COLLATERAL.collateralTotal);
    expect(selection.requiredLovelaces).toBe(GOLDEN_COLLATERAL.requiredLovelaces);
    expect(selection.netLovelaces).toBe(GOLDEN_COLLATERAL.requiredLovelaces);
    expect(selection.totCollateral).toBe(GOLDEN_COLLATERAL.requiredLovelaces);
    expect(selection.collateralReturn).toBeDefined();
    if (selection.collateralReturn === undefined) throw new Error("missing return");
    expect(selection.collateralReturn.address.toString()).toBe(WALLET_ADDR.toString());
    expect(selection.collateralReturn.value.lovelaces).toBe(GOLDEN_COLLATERAL.returnLovelaces);
    // Return + net = total collateral.
    expect(
      selection.collateralReturn.value.lovelaces + (selection.totCollateral ?? 0n),
    ).toBe(selection.totalLovelaces);
  });

  test("collateral selection excludes token-bearing UTxOs and requires ADA-only", () => {
    // Even though U_TOKEN is much larger, only ADA-only U_B is eligible.
    const selection = selectCollateral([U_TOKEN, U_B], WALLET_ADDR, 165_853n, PP);
    expect(selection.collateral.map((u) => utxoKey(u.utxoRef))).toEqual([
      utxoKey(U_B.utxoRef),
    ]);
    // Excluding U_B leaves only the token UTxO -> insufficient ADA-only collateral.
    expect(() =>
      selectCollateral([U_TOKEN, U_B], WALLET_ADDR, 165_853n, PP, {
        excludeKeys: [utxoKey(U_B.utxoRef)],
      }),
    ).toThrow(WalletError);
    try {
      selectCollateral([U_TOKEN], WALLET_ADDR, 165_853n, PP);
    } catch (err) {
      expect(err).toBeInstanceOf(WalletError);
      expect((err as WalletError).code).toBe("insufficient_collateral");
    }
  });

  test("collateral excess below min-UTxO omits collateralReturn (net = full collateral)", () => {
    const selection = selectCollateral([U_SMALL], WALLET_ADDR, GOLDEN_COLLATERAL.fee, PP);
    expect(selection.collateral.map((u) => utxoKey(u.utxoRef))).toEqual([
      utxoKey(U_SMALL.utxoRef),
    ]);
    expect(selection.requiredLovelaces).toBe(GOLDEN_COLLATERAL.requiredLovelaces);
    expect(selection.totalLovelaces).toBe(248_900n);
    expect(selection.netLovelaces).toBe(248_900n);
    expect(selection.collateralReturn).toBeUndefined();
    expect(selection.totCollateral).toBeUndefined();
  });

  test("attachCollateral writes collateralInputs / collateralReturn / totCollateral", () => {
    const selection = selectCollateral([U_A, U_B], WALLET_ADDR, GOLDEN_COLLATERAL.fee, PP, {
      excludeKeys: [utxoKey(U_A.utxoRef)],
    });
    const baseTx = new Tx({
      body: new TxBody({
        inputs: [U_A] as [UTxO],
        outputs: [new TxOut({ address: OTHER_ADDR, value: Value.lovelaces(2_000_000n) })],
        fee: GOLDEN_COLLATERAL.fee,
      }),
      witnesses: new TxWitnessSet({}),
      isScriptValid: true,
    } as never);
    const attached = attachCollateral(baseTx, selection);
    expect(attached.body.collateralInputs?.map((u) => utxoKey(u.utxoRef))).toEqual([
      utxoKey(U_B.utxoRef),
    ]);
    expect(attached.body.collateralReturn?.value.lovelaces).toBe(
      GOLDEN_COLLATERAL.returnLovelaces,
    );
    expect(attached.body.totCollateral).toBe(GOLDEN_COLLATERAL.requiredLovelaces);
    expect(
      BigInt(attached.body.collateralReturn!.value.lovelaces) + BigInt(attached.body.totCollateral!),
    ).toBe(GOLDEN_COLLATERAL.collateralTotal);
  });

  test("coverFeeTx golden: fee, change, collateral fuel input", () => {
    const partialTx = new Tx({
      body: new TxBody({
        inputs: [U_A] as [UTxO],
        outputs: [new TxOut({ address: OTHER_ADDR, value: Value.lovelaces(2_000_000n) })],
        fee: 0n,
      }),
      witnesses: new TxWitnessSet({}),
      isScriptValid: true,
    } as never);
    const wallet = new TinyWallet({
      network: "testnet",
      signingKey: hexToBytes(WALLET_SEED_HEX),
      initialUtxos: [U_A, U_B],
    });
    const result = coverFeeTx({
      protocolParams: PP,
      walletUTxO: wallet.getUTxO(),
      partialTx,
    });
    expect(result.ok).toBe(true);
    if (!result.ok) throw new Error(`coverFee failed: ${result.error.kind}`);
    expect(result.fee).toBe(GOLDEN_COVER_FEE.fee);
    expect(result.changeLovelaces).toBe(GOLDEN_COVER_FEE.changeLovelaces);
    expect(result.tx.body.fee).toBe(GOLDEN_COVER_FEE.fee);
    expect(result.tx.body.outputs.map((o) => o.value.lovelaces)).toEqual([
      ...GOLDEN_COVER_FEE.outputs,
    ]);
    expect(result.change.address.toString()).toBe(WALLET_ADDR.toString());
    expect(result.collateralInputs.map((r) => utxoKey(r))).toEqual([utxoKey(U_A.utxoRef)]);
    expect(result.fuelInput.toString()).toBe(U_A.utxoRef.toString());
    expect(result.tx.body.collateralInputs?.map((u) => utxoKey(u.utxoRef))).toEqual([
      utxoKey(U_A.utxoRef),
    ]);
    expect(result.txBytes.length).toBe(GOLDEN_COVER_FEE.txSize);
    // Wallet.getSeedInput = fuel UTxO (largest ADA-only; U_A 10 ADA > U_B 5 ADA).
    expect(wallet.getSeedInput()?.toString()).toBe(U_A.utxoRef.toString());
  });

  test("coverFee fails cleanly: insufficient funds, no fuel, unknown input", () => {
    const wallet = new TinyWallet({
      network: "testnet",
      signingKey: hexToBytes(WALLET_SEED_HEX),
      initialUtxos: [U_A, U_B],
    });
    const tooBig = new Tx({
      body: new TxBody({
        inputs: [U_A] as [UTxO],
        outputs: [new TxOut({ address: OTHER_ADDR, value: Value.lovelaces(9_900_000n) })],
        fee: 0n,
      }),
      witnesses: new TxWitnessSet({}),
      isScriptValid: true,
    } as never);
    const notEnough = coverFeeTx({
      protocolParams: PP,
      walletUTxO: wallet.getUTxO(),
      partialTx: tooBig,
    });
    expect(notEnough.ok).toBe(false);
    if (notEnough.ok) throw new Error("expected error");
    expect(notEnough.error.kind).toBe("ErrNotEnoughFunds");
    if (notEnough.error.kind !== "ErrNotEnoughFunds") throw new Error("wrong kind");
    expect(notEnough.error.changeError.inputBalance).toBe(10_000_000n);
    expect(notEnough.error.changeError.outputBalance).toBeGreaterThan(10_000_000n);
    expect(() =>
      coverFeeTxOrThrow({
        protocolParams: PP,
        walletUTxO: wallet.getUTxO(),
        partialTx: tooBig,
      }),
    ).toThrow(WalletError);

    const tokenOnly = new TinyWallet({
      network: "testnet",
      signingKey: hexToBytes(WALLET_SEED_HEX),
      initialUtxos: [U_TOKEN],
    });
    const noFuel = coverFeeTx({
      protocolParams: PP,
      walletUTxO: tokenOnly.getUTxO(),
      partialTx: new Tx({
        body: new TxBody({
          inputs: [U_TOKEN] as [UTxO],
          outputs: [new TxOut({ address: OTHER_ADDR, value: Value.lovelaces(1_000_000n) })],
          fee: 0n,
        }),
        witnesses: new TxWitnessSet({}),
        isScriptValid: true,
      } as never),
    });
    expect(noFuel.ok).toBe(false);
    if (noFuel.ok) throw new Error("expected error");
    expect(noFuel.error.kind).toBe("ErrNoFuelUTxOFound");

    const unknown = mkUtxo("ee", 0, 9_000_000n, OTHER_ADDR);
    const unknownResult = coverFeeTx({
      protocolParams: PP,
      walletUTxO: wallet.getUTxO(),
      partialTx: new Tx({
        body: new TxBody({
          inputs: [unknown] as [UTxO],
          outputs: [new TxOut({ address: WALLET_ADDR, value: Value.lovelaces(2_000_000n) })],
          fee: 0n,
        }),
        witnesses: new TxWitnessSet({}),
        isScriptValid: true,
      } as never),
    });
    expect(unknownResult.ok).toBe(false);
    if (unknownResult.ok) throw new Error("expected error");
    expect(unknownResult.error.kind).toBe("ErrUnknownInput");
    if (unknownResult.error.kind === "ErrUnknownInput") {
      expect(unknownResult.error.input).toBe(`${"ee".repeat(32)}#0`);
    }
  });
});

// ---------------------------------------------------------------------------
// 3. applyTxs (valid / invalid collateral return) + block decode + rollback
// ---------------------------------------------------------------------------

describe("TinyWallet applyTxs, chain sync blocks and rollback", () => {
  test("applyTxs Phase2Valid spends inputs and adds outputs only at wallet address", () => {
    const tx = conwayTx([U_A], [out(2_000_000n, OTHER_ADDR), out(7_800_000n, WALLET_ADDR)], {
      fee: 200_000n,
    });
    const txIdHex = toHex(tx.body.hash.toBuffer());
    const next = applyTxs([tx], WALLET_ADDR, walletUTxOMap([U_A, U_B]));
    expect(next.has(utxoKey(U_A.utxoRef))).toBe(false);
    expect(next.has(utxoKey(U_B.utxoRef))).toBe(true);
    expect(next.get(`${txIdHex}#1`)?.resolved.value.lovelaces).toBe(7_800_000n);
    expect(next.has(`${txIdHex}#0`)).toBe(false); // other address
    expect(next.size).toBe(2);
  });

  test("applyTxs Phase2Invalid spends collateral and returns collateralReturn change", () => {
    const spendUnknown = mkUtxo("99", 0, 8_000_000n, OTHER_ADDR);
    const invalidTx = conwayTx(
      [spendUnknown],
      [out(1_000_000n, WALLET_ADDR), out(1_000_000n, OTHER_ADDR)],
      {
        fee: 100_000n,
        isScriptValid: false,
        collateralInputs: [U_B],
        collateralReturn: new TxOut({ address: WALLET_ADDR, value: Value.lovelaces(4_700_000n) }),
        totCollateral: 300_000n,
      },
    );
    const txIdHex = toHex(invalidTx.body.hash.toBuffer());
    const next = applyTxs([invalidTx], WALLET_ADDR, walletUTxOMap([U_A, U_B]));
    // Collateral input spent; regular input untouched.
    expect(next.has(utxoKey(U_B.utxoRef))).toBe(false);
    expect(next.has(utxoKey(U_A.utxoRef))).toBe(true);
    // Regular outputs not produced; only collateralReturn at index outputs.length.
    expect(next.has(`${txIdHex}#0`)).toBe(false);
    expect(next.has(`${txIdHex}#1`)).toBe(false);
    expect(next.get(`${txIdHex}#2`)?.resolved.value.lovelaces).toBe(4_700_000n);
    expect(next.size).toBe(2);
  });

  test("decodeWalletBlockTxs + updateFromBlockBytes tracks wallet UTxOs", () => {
    const tx1 = conwayTx([U_A], [out(2_000_000n, OTHER_ADDR), out(7_800_000n, WALLET_ADDR)], {
      fee: 200_000n,
    });
    const tx1Id = toHex(tx1.body.hash.toBuffer());
    const bytes1 = conwayBlockBytesAt([tx1], 10n, 1n);
    const decoded = decodeWalletBlockTxs(bytes1);
    expect(decoded.era).toBe("conway");
    expect(decoded.slot).toBe(10n);
    expect(decoded.blockNumber).toBe(1n);
    expect(decoded.txs.length).toBe(1);
    expect(decoded.txs[0]!.isScriptValid).toBe(true);

    const logs: string[] = [];
    const wallet = new TinyWallet({
      network: "testnet",
      signingKey: hexToBytes(WALLET_SEED_HEX),
      initialUtxos: [U_A, U_B],
      logger: (line) => logs.push(line),
    });
    wallet.updateFromBlockBytes(pointOf(10n, 0x10), bytes1);
    expect(wallet.getUTxO().has(utxoKey(U_A.utxoRef))).toBe(false);
    expect(wallet.getUTxO().has(utxoKey(U_B.utxoRef))).toBe(true);
    expect(wallet.getUTxO().get(`${tx1Id}#1`)?.resolved.value.lovelaces).toBe(7_800_000n);
    expect(wallet.getUTxO().size).toBe(2);
    expect(logs.some((l) => l.startsWith("event=wallet_begin_update"))).toBe(true);
    expect(logs.some((l) => l.startsWith("event=wallet_end_update"))).toBe(true);
  });

  test("rollback removes rolled-back wallet UTxO and restores snapshot", () => {
    const tx1 = conwayTx([U_A], [out(2_000_000n, OTHER_ADDR), out(7_800_000n, WALLET_ADDR)], {
      fee: 200_000n,
    });
    const tx1Id = toHex(tx1.body.hash.toBuffer());
    const producedKey = `${tx1Id}#1`;
    const producedOut = new TxOut({ address: WALLET_ADDR, value: Value.lovelaces(7_800_000n) });
    const producedUtxo = new UTxO({
      utxoRef: new TxOutRef({ id: new Hash32(tx1Id), index: 1 }),
      resolved: producedOut,
    });
    // tx2 spends the change produced by tx1 to another address: wallet becomes {U_B}.
    const tx2 = conwayTx([producedUtxo], [out(7_700_000n, OTHER_ADDR)], { fee: 100_000n });
    const bytes1 = conwayBlockBytesAt([tx1], 10n, 1n);
    const bytes2 = conwayBlockBytesAt([tx2], 20n, 2n);

    const logs: string[] = [];
    const wallet = new TinyWallet({
      network: "testnet",
      signingKey: hexToBytes(WALLET_SEED_HEX),
      initialUtxos: [U_A, U_B],
      logger: (line) => logs.push(line),
    });
    wallet.updateFromBlockBytes(pointOf(10n, 0x10), bytes1);
    expect(wallet.getUTxO().has(producedKey)).toBe(true);

    wallet.updateFromBlockBytes(pointOf(20n, 0x20), bytes2);
    expect(wallet.getUTxO().has(utxoKey(U_B.utxoRef))).toBe(true);
    expect(wallet.getUTxO().has(producedKey)).toBe(false);
    expect(wallet.getUTxO().size).toBe(1);

    // A later rollback to slot 10 (point before block 2) must restore the block-1
    // snapshot: produced UTxO back, tx2's spend undone.
    wallet.rollback(pointOf(10n, 0x10));
    expect(wallet.getUTxO().has(producedKey)).toBe(true);
    expect(wallet.getUTxO().has(utxoKey(U_A.utxoRef))).toBe(false);
    expect(wallet.getUTxO().size).toBe(2);

    // Rollback to before block 1 (slot 5): produced wallet UTxO is removed and the
    // initial snapshot (U_A, U_B) is restored.
    wallet.rollback(pointOf(5n, 0x05));
    expect(wallet.getUTxO().has(producedKey)).toBe(false);
    expect(wallet.getUTxO().has(utxoKey(U_A.utxoRef))).toBe(true);
    expect(wallet.getUTxO().has(utxoKey(U_B.utxoRef))).toBe(true);
    expect(wallet.getUTxO().size).toBe(2);
    expect(chainPointSlot(wallet.getTip())).toBe(5n);
    expect(logs.some((l) => l.startsWith("event=wallet_rollback"))).toBe(true);
  });

  test("update skips blocks older than the wallet tip", () => {
    const logs: string[] = [];
    const wallet = new TinyWallet({
      network: "testnet",
      signingKey: hexToBytes(WALLET_SEED_HEX),
      initialUtxos: [U_A, U_B],
      initialPoint: pointOf(50n, 0x50),
      logger: (line) => logs.push(line),
    });
    const tx = conwayTx([U_A], [out(9_000_000n, WALLET_ADDR)], { fee: 200_000n });
    const before = wallet.getUTxO();
    wallet.update(pointOf(40n, 0x40), [tx]);
    expect(wallet.getUTxO()).toBe(before);
    expect(wallet.getUTxO().has(utxoKey(U_A.utxoRef))).toBe(true);
    expect(logs.some((l) => l.startsWith("event=wallet_skip_update"))).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// 4. LocalTxSubmission response mapping from fixture
// ---------------------------------------------------------------------------

describe("TinyWallet LocalTxSubmission submit mapping", () => {
  test("signed tx CBOR wire frame -> Accepted", async () => {
    const built = goldenBuild();
    const frames: Uint8Array[] = [];
    const fake = makeFakeNode((proto, payload, socket) => {
      if (proto !== P_TX_SUBMIT) return false;
      frames.push(payload);
      socket.sendFromServer(P_TX_SUBMIT, fromHex(HEX_TX_ACCEPT));
      return true;
    });
    const client = await connectFake(fake);
    const result = await submitWalletTx(client, built.signedTx, { era: "conway" });
    expect(result.kind).toBe("Accepted");
    expect(frames.length).toBe(1);
    expect(toHex(frames[0]!)).toBe(toHex(encodeLocalTxSubmit(built.txBytes, 6)));
    expect(decodeLocalTxSubmitMessage(frames[0]!).kind).toBe("submit");
    client.close();
  });

  test("reject frame maps to Rejected FailedToPostTx; era mismatch -> RebuildRequired", async () => {
    const built = goldenBuild();

    const fakeApply = makeFakeNode((proto, payload, socket) => {
      if (proto !== P_TX_SUBMIT) return false;
      socket.sendFromServer(P_TX_SUBMIT, fromHex(HEX_TX_REJECT_APPLY));
      return true;
    });
    const clientApply = await connectFake(fakeApply);
    const rejected = await submitWalletTx(clientApply, built.signedTx, { era: "conway" });
    expect(rejected.kind).toBe("Rejected");
    if (rejected.kind !== "Rejected") throw new Error("expected rejected");
    expect(rejected.error.kind).toBe("FailedToPostTx");
    clientApply.close();

    const eraMismatchFrame = Cbor.encode(
      new CborArray([
        new CborUInt(2n),
        new CborArray([
          new CborArray([new CborUInt(6n), new CborText("Conway")]),
          new CborArray([new CborUInt(7n), new CborText("Dijkstra")]),
        ]),
      ]),
    );
    const fakeEra = makeFakeNode((proto, payload, socket) => {
      if (proto !== P_TX_SUBMIT) return false;
      socket.sendFromServer(P_TX_SUBMIT, eraMismatchFrame);
      return true;
    });
    const clientEra = await connectFake(fakeEra);
    const rebuilt = await submitWalletTx(clientEra, built.signedTx, { era: "conway" });
    expect(rebuilt.kind).toBe("RebuildRequired");
    clientEra.close();
  });
});

// ---------------------------------------------------------------------------
// 5. Smoke CLI named skip
// ---------------------------------------------------------------------------

describe("TinyWallet smoke CLI", () => {
  test("without N2C_SOCKET the smoke emits a named skip and exits 0", () => {
    const proc = Bun.spawnSync(["bun", "src/chain/direct/wallet.ts", "--smoke"], {
      cwd: join(import.meta.dir, ".."),
      env: {
        ...process.env,
        N2C_SOCKET: "",
        NETWORK_MAGIC: "",
        N2C_WALLET_SIGNING_KEY: "",
        N2C_WALLET_SIGNING_KEY_HEX: "",
      },
    });
    expect(proc.exitCode).toBe(0);
    const stdout = proc.stdout.toString();
    expect(stdout).toContain("event=wallet_smoke");
    expect(stdout).toContain("skip=true");
    expect(stdout).toContain("ok=true");
    expect(stdout).toContain("reason=no_n2c_socket");
  });
});
