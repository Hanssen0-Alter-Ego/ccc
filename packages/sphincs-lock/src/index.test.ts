import {
  bytesFrom,
  Cell,
  ClientJsonRpc,
  ClientPublicMainnet,
  ClientPublicTestnet,
  ClientTransactionResponse,
  hexFrom,
  KnownScript,
  Script,
  Transaction,
  type TransactionLike,
  WitnessArgs,
} from "@ckb-ccc/core";
import { describe, expect, it, vi } from "vitest";
import { SignerCkbSphincs } from "./index.js";

const publicKey = Uint8Array.from({ length: 32 }, (_, i) => i);
const signature = new Uint8Array(7856).fill(0x5a);
const otherLock = Script.from({
  codeHash: "0x" + "7f".repeat(32),
  hashType: "type",
  args: "0x" + "dd".repeat(20),
});
const typeScript = Script.from({
  codeHash: "0x" + "2a".repeat(32),
  hashType: "type",
  args: "0x0d0f",
});

function outPoint(i: string) {
  return { txHash: "0x" + i.repeat(32), index: 0 };
}

function previousCell(
  i: string,
  output: NonNullable<TransactionLike["outputs"]>[number],
  data: string,
) {
  const transaction = Transaction.from({
    inputs: [{ outPoint: outPoint(i) }],
    outputs: [output],
    outputsData: [data],
  });
  const outPointOfCell = { txHash: transaction.hash(), index: 0 };
  return {
    response: ClientTransactionResponse.from({
      transaction,
      status: "committed",
    }),
    input: {
      outPoint: outPointOfCell,
      cellOutput: transaction.outputs[0],
      outputData: data,
    },
  };
}

async function fixture(presentEmptyOutputType = true) {
  const signDigest = vi.fn((_digest: Uint8Array) => signature);
  const client = new ClientPublicTestnet();
  const signer = new SignerCkbSphincs(client, {
    publicKey,
    signDigest,
  });
  const [, { script: lock }] = await signer.getAddressObjs();
  const previous = [
    previousCell("01", { capacity: 100_00000000n, lock: otherLock }, "0x77"),
    previousCell(
      "02",
      { capacity: 120_00000000n, lock, type: typeScript },
      "0x123456",
    ),
    previousCell("03", { capacity: 100_00000000n, lock }, "0x"),
  ];
  const rpc = vi
    .spyOn(client, "getTransactionNoCache")
    .mockImplementation(
      async (hash) =>
        previous.find(({ input }) => input.outPoint.txHash === hash)?.response,
    );
  return {
    client,
    lock,
    rpc,
    signDigest,
    signer,
    previous,
    tx: Transaction.from({
      inputs: previous.map(({ input }) => input),
      outputs: [
        { capacity: 99_99980000n, lock: otherLock },
        { capacity: 220_00000000n, lock },
      ],
      witnesses: [
        "0xdeadbeef",
        WitnessArgs.from({
          inputType: "0x42",
          outputType: presentEmptyOutputType ? "0x" : undefined,
        }).toBytes(),
        "0xeeff",
        "0xaabb",
      ],
    }),
  };
}

describe("SLH-DSA-SHA2-128s CKB lock", () => {
  it("selects the registered mainnet deployment and validates the public key", async () => {
    const client = new ClientPublicMainnet();
    const signer = new SignerCkbSphincs(client, { publicKey });
    const mainnet = await signer.getAddressObjs();
    const deployment = await client.getKnownScript(KnownScript.Sphincs);
    expect(mainnet).toHaveLength(1);
    expect(mainnet[0].toString()).toMatch(/^ckb1/);
    expect(mainnet[0].script).toMatchObject({
      codeHash: deployment.codeHash,
      hashType: "type",
      // Independent Python hashlib BLAKE2b-256 vector over the prefix and bytes 0..31.
      args: "0x6d67c3add6d2fec27bedb0383a97abf7d0ed4084af15f85200c4e362d4201134",
    });
    expect(
      () => new SignerCkbSphincs(client, { publicKey: new Uint8Array(33) }),
    ).toThrow("32 bytes");
  });

  it("recommends data2 and restores both testnet addresses from the same key", async () => {
    const client = new ClientPublicTestnet();
    const signer = new SignerCkbSphincs(client, { publicKey });
    const [data2, data1] = await signer.getAddressObjs();
    const deployment = await client.getKnownScript(KnownScript.Sphincs);
    expect([data2.script.hashType, data1.script.hashType]).toEqual([
      "data2",
      "data1",
    ]);
    expect(data2.script.codeHash).toBe(deployment.codeHash);
    expect(data1.script.codeHash).toBe(deployment.codeHash);
    expect(data1.script.args).toBe(data2.script.args);
    expect(data1.toString()).not.toBe(data2.toString());
    expect(data2.toString()).toMatch(/^ckt1/);
    expect(await signer.getRecommendedAddress()).toBe(data2.toString());
    const restored = new SignerCkbSphincs(client, {
      publicKey: hexFrom(publicKey),
    });
    expect(await restored.getAddresses()).toEqual([
      data2.toString(),
      data1.toString(),
    ]);
  });

  it("uses the registered script on a custom client instead of inferring from its prefix", async () => {
    class LocalClient extends ClientJsonRpc {
      get addressPrefix() {
        return "ckt";
      }
    }
    const empty = new LocalClient("http://127.0.0.1:8114");
    await expect(
      new SignerCkbSphincs(empty, { publicKey }).getAddressObjs(),
    ).rejects.toThrow("No script information was found for Sphincs");
    const client = new LocalClient("http://127.0.0.1:8114", {
      scripts: {
        [KnownScript.Sphincs]: {
          codeHash: otherLock.codeHash,
          hashType: "data2",
          cellDeps: [
            { cellDep: { outPoint: outPoint("fb"), depType: "code" } },
          ],
        },
      },
    });
    const signer = new SignerCkbSphincs(client, { publicKey });
    const [address] = await signer.getAddressObjs();
    expect(await signer.getAddresses()).toHaveLength(1);
    expect(address.script).toMatchObject({
      codeHash: otherLock.codeHash,
      hashType: "data2",
    });
    const previous = previousCell(
      "fc",
      { capacity: 100_00000000n, lock: address.script },
      "0x",
    );
    vi.spyOn(client, "getTransactionNoCache").mockResolvedValue(
      previous.response,
    );
    const prepared = await signer.prepareTransaction({
      inputs: [previous.input],
    });
    expect(prepared.cellDeps).toHaveLength(1);
    expect(prepared.cellDeps[0].outPoint.txHash).toBe(outPoint("fb").txHash);
  });

  it("signs each supported group independently and preserves other witnesses", async () => {
    const client = new ClientPublicTestnet();
    const secondSignature = new Uint8Array(7856).fill(0x6b);
    const signDigest = vi
      .fn((_digest: Uint8Array) => signature)
      .mockReturnValueOnce(signature)
      .mockReturnValueOnce(secondSignature);
    const signer = new SignerCkbSphincs(client, {
      publicKey,
      signDigest,
    });
    const [{ script: data2 }, { script: data1 }] =
      await signer.getAddressObjs();
    const previous = [otherLock, data1, data2, data1].map((lock, i) =>
      previousCell(
        "0" + (i + 1),
        { capacity: 100_00000000n, lock },
        ["0x11", "0x22", "0x33", "0x"][i],
      ),
    );
    vi.spyOn(client, "getTransactionNoCache").mockImplementation(
      async (hash) =>
        previous.find(({ input }) => input.outPoint.txHash === hash)?.response,
    );
    const tx = Transaction.from({
      inputs: previous.map(({ input }) => input),
      outputs: [
        { capacity: 100_00000000n, lock: otherLock },
        { capacity: 299_99970000n, lock: data2 },
      ],
      witnesses: [
        "0xfeed",
        WitnessArgs.from({ inputType: "0x12" }).toBytes(),
        WitnessArgs.from({ outputType: "0x" }).toBytes(),
        "0xef",
        "0xaabb",
      ],
    });
    const prepared = await signer.prepareTransaction(tx);
    expect(prepared.cellDeps).toHaveLength(1);
    expect(prepared.hash()).toBe(
      "0xf2080acb68a025162fee3d39585e967d7c2715aba0685ac08587f615f9dda1cb",
    );
    const prefix = "0x8001010163" + hexFrom(publicKey).slice(2);
    for (const i of [1, 2]) {
      expect(prepared.getWitnessArgsUnsafe(i)?.lock).toBe(
        prefix + "00".repeat(7856),
      );
    }
    const signed = await signer.signOnlyTransaction(prepared);
    // Independent Molecule / Python BLAKE2b oracle for data1 (inputs 1,3)
    // and data2 (input 2), with different first witness type fields.
    expect(signDigest.mock.calls).toEqual([
      [
        bytesFrom(
          "0x2ecf47d9c36ccc2db6a4a570aa1bf6d7aa9e3d3f98d8a3665d7a49b8f0cd2f17",
        ),
      ],
      [
        bytesFrom(
          "0xd68f9d382dd4eec97dacbcbccfcd68793f57dc0393dc50819ae4031440632008",
        ),
      ],
    ]);
    expect(signed.getWitnessArgsUnsafe(1)).toMatchObject({
      lock: prefix + "5a".repeat(7856),
      inputType: "0x12",
      outputType: undefined,
    });
    expect(signed.getWitnessArgsUnsafe(2)).toMatchObject({
      lock: prefix + "6b".repeat(7856),
      inputType: undefined,
      outputType: "0x",
    });
    expect(signed.witnesses[0]).toBe(tx.witnesses[0]);
    expect(signed.witnesses.slice(3)).toEqual(tx.witnesses.slice(3));
    expect(signed.toBytes().length).toBe(prepared.toBytes().length);
    expect(signed.hash()).toBe(prepared.hash());

    const partial = prepared.clone();
    partial.witnesses[2] = tx.witnesses[2];
    signDigest.mockClear();
    await expect(signer.signOnlyTransaction(partial)).rejects.toThrow(
      "Prepare",
    );
    expect(signDigest).not.toHaveBeenCalled();
  });

  it("sizes both groups and sends change to data2 by default", async () => {
    const client = new ClientPublicTestnet();
    const signer = new SignerCkbSphincs(client, {
      publicKey,
      signDigest: () => signature,
    });
    const [{ script: data2 }, { script: data1 }] =
      await signer.getAddressObjs();
    const previous = Transaction.from({
      inputs: [{ outPoint: outPoint("99") }],
      outputs: [data1, data2].map((lock) => ({
        capacity: 100_00000000n,
        lock,
      })),
    });
    const rpc = vi.spyOn(client, "getTransactionNoCache").mockResolvedValue(
      ClientTransactionResponse.from({
        transaction: previous,
        status: "committed",
      }),
    );
    const tx = Transaction.from({
      inputs: previous.outputs.map((cellOutput, i) => ({
        outPoint: { txHash: previous.hash(), index: i },
        cellOutput,
        outputData: "0x",
      })),
      outputs: [{ capacity: 100_00000000n, lock: otherLock }],
    });
    const feeRate = 1_234n;
    await tx.completeFeeBy(signer, feeRate, undefined, {
      shouldAddInputs: false,
    });
    expect(rpc).toHaveBeenCalledTimes(1);
    expect(tx.outputs).toHaveLength(2);
    expect(tx.outputs[1].lock.eq(data2)).toBe(true);
    expect(tx.witnesses).toHaveLength(2);
    expect(tx.cellDeps).toHaveLength(1);
    expect(tx.toBytes().length).toBeGreaterThan(2 * 7893);
    const signed = await signer.signOnlyTransaction(tx);
    expect(signed.toBytes().length).toBe(tx.toBytes().length);
    expect(await signed.getFee(client)).toBe(signed.estimateFee(feeRate));
  });

  it.each([
    [
      true,
      "0xf23eae581a0b3f279d1d88a5300819480c7fab58017ee6722bdab700831eaa3a",
    ],
    [
      false,
      "0x4cdb727522aa776c3a77e28aa79eee5eba8daf055fb03d16dd75d962c5f9da38",
    ],
  ])(
    "composes and signs a non-leading group (empty output type: %s)",
    async (present, expected) => {
      // Oracle: independent Molecule encoding and Python hashlib.blake2b,
      // following the upstream Rust CKB_TX_MESSAGE_ALL serialization.
      const { client, signer, signDigest, tx } = await fixture(present);
      const prepared = await signer.prepareTransaction(tx);
      expect(signDigest).not.toHaveBeenCalled();
      expect(prepared.hash()).toBe(
        "0x620e5274aa3a6c10b6fc2ebf9807b1db38b297934f23025bd38404ad1712023d",
      );
      expect(tx.cellDeps).toHaveLength(0);
      expect(prepared.cellDeps).toHaveLength(1);
      const deployment = await client.getKnownScript(KnownScript.Sphincs);
      expect(prepared.cellDeps[0].eq(deployment.cellDeps[0].cellDep)).toBe(
        true,
      );
      const prefix = "0x8001010163" + hexFrom(publicKey).slice(2);
      expect(prepared.getWitnessArgsUnsafe(1)?.lock).toBe(
        prefix + "00".repeat(7856),
      );
      const signed = await signer.signOnlyTransaction(prepared);
      expect(signDigest).toHaveBeenCalledExactlyOnceWith(bytesFrom(expected));
      expect(signed.hash()).toBe(prepared.hash());
      expect(signed.estimateFee(1_000n)).toBe(prepared.estimateFee(1_000n));
      expect(signed.getWitnessArgsUnsafe(1)).toMatchObject({
        lock: prefix + "5a".repeat(7856),
        inputType: "0x42",
        outputType: present ? "0x" : undefined,
      });
      expect(signed.witnesses[0]).toBe(tx.witnesses[0]);
      expect(signed.witnesses.slice(2)).toEqual(tx.witnesses.slice(2));
      expect((await signer.prepareTransaction(prepared)).toBytes()).toEqual(
        prepared.toBytes(),
      );
    },
  );

  it("signs cells collected without data using the full previous output", async () => {
    const { client, lock, previous, rpc, signer, signDigest, tx } =
      await fixture();
    const indexedCell = Cell.from({ ...previous[1].input, outputData: "0x" });
    vi.spyOn(client, "findCellsPagedNoCache")
      .mockResolvedValueOnce({
        cells: [indexedCell],
        lastCursor: "",
      })
      .mockResolvedValue({ cells: [], lastCursor: "" });
    const collected: Cell[] = [];
    for await (const cell of client.findCellsByLock(lock, undefined, false)) {
      collected.push(cell);
    }
    expect(collected).toHaveLength(1);
    const [withoutData] = collected;
    await client.cache.recordCells(withoutData);
    expect((await client.getCell(withoutData.outPoint))?.outputData).toBe("0x");
    tx.inputs[1].outputData = withoutData.outputData;

    const prepared = await signer.prepareTransaction(tx);
    expect(tx.inputs[1].outputData).toBe("0x");
    expect(prepared.inputs[1].outputData).toBe("0x123456");
    expect(rpc).toHaveBeenCalledTimes(3);
    await signer.signOnlyTransaction(prepared);
    expect(rpc).toHaveBeenCalledTimes(3); // Reuses the verified full transaction cache.
    expect(signDigest).toHaveBeenCalledExactlyOnceWith(
      bytesFrom(
        "0xf23eae581a0b3f279d1d88a5300819480c7fab58017ee6722bdab700831eaa3a",
      ),
    );
  });

  it("does not sign when a previous output cannot be resolved", async () => {
    const { rpc, signer, signDigest, tx } = await fixture();
    rpc.mockResolvedValue(undefined);
    await expect(signer.signTransaction(tx)).rejects.toThrow(
      "Unable to resolve SPHINCS+ input",
    );
    expect(signDigest).not.toHaveBeenCalled();
  });

  it("estimates fees with a single placeholder for multiple inputs and change", async () => {
    const { signer, lock, rpc, signDigest } = await fixture();
    const previous = ["01", "02"].map((i) =>
      previousCell(i, { capacity: 100_00000000n, lock }, "0x"),
    );
    rpc.mockImplementation(
      async (hash) =>
        previous.find(({ input }) => input.outPoint.txHash === hash)?.response,
    );
    const tx = Transaction.from({
      inputs: previous.map(({ input }) => input),
      outputs: [{ capacity: 100_00000000n, lock: otherLock }],
    });
    await tx.completeFeeBy(signer, 1_000n, undefined, {
      shouldAddInputs: false,
    });
    expect(signDigest).not.toHaveBeenCalled();
    expect(tx.outputs).toHaveLength(2);
    expect(
      tx.outputs[1].lock.eq((await signer.getRecommendedAddressObj()).script),
    ).toBe(true);
    expect(tx.estimateFee(1_000n)).toBeGreaterThan(7_893n);
    expect(
      200_00000000n - tx.outputs[0].capacity - tx.outputs[1].capacity,
    ).toBe(tx.estimateFee(1_000n));
    expect((await signer.signOnlyTransaction(tx)).toBytes().length).toBe(
      tx.toBytes().length,
    );
  });

  it("does not prepare or sign a transaction with no matching group", async () => {
    const { signer, tx, signDigest } = await fixture();
    tx.inputs.splice(1);
    const signed = await signer.signTransaction(tx);
    expect(signDigest).not.toHaveBeenCalled();
    expect(signed.toBytes()).toEqual(tx.toBytes());
  });

  it("fails closed if the transaction or signing backend is not ready", async () => {
    const { client, signer, tx, signDigest } = await fixture();
    await expect(signer.signOnlyTransaction(tx)).rejects.toThrow("Prepare");
    expect(signDigest).not.toHaveBeenCalled();
    const watchOnly = new SignerCkbSphincs(client, {
      publicKey,
    });
    const prepared = await watchOnly.prepareTransaction(tx);
    await expect(watchOnly.signOnlyTransaction(prepared)).rejects.toThrow(
      "No SPHINCS+ signing backend",
    );
    signDigest.mockReturnValueOnce(new Uint8Array(20));
    await expect(signer.signOnlyTransaction(prepared)).rejects.toThrow(
      "7,856 bytes",
    );
  });
});
