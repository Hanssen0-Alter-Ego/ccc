import {
  bytesFrom,
  ClientPublicMainnet,
  ClientPublicTestnet,
  hexFrom,
  Script,
  Transaction,
  WitnessArgs,
} from "@ckb-ccc/core";
import { describe, expect, it, vi } from "vitest";
import {
  SignerCkbSphincs,
  SPHINCS_LOCK_MAINNET,
  SPHINCS_LOCK_TESTNET,
  sphincsLockArgs,
} from "./index.js";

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

async function fixture(presentEmptyOutputType = true) {
  const signDigest = vi.fn((_digest: Uint8Array) => signature);
  const client = new ClientPublicTestnet();
  const signer = new SignerCkbSphincs(client, {
    publicKey,
    deployment: SPHINCS_LOCK_TESTNET,
    signDigest,
  });
  const { script: lock } = await signer.getRecommendedAddressObj();
  return {
    lock,
    signDigest,
    signer,
    tx: Transaction.from({
      inputs: [
        {
          outPoint: outPoint("01"),
          cellOutput: { capacity: 100_00000000n, lock: otherLock },
          outputData: "0x77",
        },
        {
          outPoint: outPoint("02"),
          cellOutput: { capacity: 120_00000000n, lock, type: typeScript },
          outputData: "0x123456",
        },
        {
          outPoint: outPoint("03"),
          cellOutput: { capacity: 100_00000000n, lock },
          outputData: "0x",
        },
      ],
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
  it("uses the documented single-key args and matches the explicit deployment", async () => {
    // Independent Python hashlib BLAKE2b-256 vector over the prefix and bytes 0..31.
    expect(sphincsLockArgs(publicKey)).toBe(
      "0x6d67c3add6d2fec27bedb0383a97abf7d0ed4084af15f85200c4e362d4201134",
    );
    expect(() => sphincsLockArgs(new Uint8Array(33))).toThrow("32 bytes");
    expect(
      () =>
        new SignerCkbSphincs(new ClientPublicTestnet(), {
          deployment: SPHINCS_LOCK_MAINNET,
          publicKey,
        }),
    ).toThrow("does not match");
    const mainnet = new SignerCkbSphincs(new ClientPublicMainnet(), {
      deployment: SPHINCS_LOCK_MAINNET,
      publicKey,
    });
    const mainAddress = await mainnet.getRecommendedAddressObj();
    const { signer, lock } = await fixture();
    const testAddress = await signer.getRecommendedAddressObj();
    expect(mainAddress.toString()).toMatch(/^ckb1/);
    expect(testAddress.toString()).toMatch(/^ckt1/);
    expect(mainAddress.script.args).toBe(lock.args);
    expect(mainAddress.script.codeHash).not.toBe(lock.codeHash);
    expect(mainAddress.script.hashType).toBe("type");
    expect(testAddress.script.hashType).toBe("data1");
  });

  it.each([
    [
      true,
      "0xdec30a883c1345ecc54d1c5ac01f2519d3f1f79aae0e874ba002faa3f2a5ef1f",
    ],
    [
      false,
      "0xe722ef55b58be7bfb7d028bf6f83ccc0f18f344869b038ef8fa2a1b006953c1a",
    ],
  ])(
    "composes and signs a non-leading group (empty output type: %s)",
    async (present, expected) => {
      // Oracle: independent Molecule encoding and Python hashlib.blake2b,
      // following the upstream Rust CKB_TX_MESSAGE_ALL serialization.
      const { signer, signDigest, tx } = await fixture(present);
      const prepared = await signer.prepareTransaction(tx);
      expect(signDigest).not.toHaveBeenCalled();
      expect(prepared.hash()).toBe(
        "0xe6f8d0ec82b122fd21e5557f397c17af1aa5450f9b3bcf58d6a404d84b775d29",
      );
      expect(tx.cellDeps).toHaveLength(0);
      expect(prepared.cellDeps).toHaveLength(1);
      expect(prepared.cellDeps[0].eq(SPHINCS_LOCK_TESTNET.cellDep)).toBe(true);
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

  it("estimates fees with a single placeholder for multiple inputs and change", async () => {
    const { signer, lock, signDigest } = await fixture();
    const tx = Transaction.from({
      inputs: [1, 2].map((i) => ({
        outPoint: outPoint("0" + i),
        cellOutput: { capacity: 100_00000000n, lock },
        outputData: "0x",
      })),
      outputs: [{ capacity: 100_00000000n, lock: otherLock }],
    });
    await tx.completeFeeBy(signer, 1_000n, undefined, {
      shouldAddInputs: false,
    });
    expect(signDigest).not.toHaveBeenCalled();
    expect(tx.outputs).toHaveLength(2);
    expect(tx.outputs[1].lock.eq(lock)).toBe(true);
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
    const { signer, tx, signDigest } = await fixture();
    await expect(signer.signOnlyTransaction(tx)).rejects.toThrow("Prepare");
    expect(signDigest).not.toHaveBeenCalled();
    const watchOnly = new SignerCkbSphincs(new ClientPublicTestnet(), {
      deployment: SPHINCS_LOCK_TESTNET,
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
