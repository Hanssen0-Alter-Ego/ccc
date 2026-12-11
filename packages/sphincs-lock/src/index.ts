import {
  Address,
  bytesFrom,
  type BytesLike,
  type CellAny,
  type Client,
  HasherCkb,
  type Hex,
  hexFrom,
  KnownScript,
  numLeToBytes,
  Script,
  Signer,
  SignerSignType,
  SignerType,
  Transaction,
  type TransactionLike,
  WitnessArgs,
} from "@ckb-ccc/core";

const ARGS_PREFIX = "0x8001010162";
const WITNESS_PREFIX = "0x8001010163";
const ARGS_PERSONAL = bytesFrom("ckb-sphincs+-sct", "utf8");
const MESSAGE_PERSONAL = bytesFrom("ckb-sphincs+-msg", "utf8");

const PUBLIC_KEY_SIZE = 32;
const SIGNATURE_SIZE = 7856;
const LOCK_SIZE = 5 + PUBLIC_KEY_SIZE + SIGNATURE_SIZE;

function sphincsLockArgs(publicKey: BytesLike): Hex {
  const key = bytesFrom(publicKey);
  if (key.length !== PUBLIC_KEY_SIZE) {
    throw new Error("An SLH-DSA-SHA2-128s public key must be 32 bytes");
  }
  return new HasherCkb(32, ARGS_PERSONAL)
    .update(ARGS_PREFIX)
    .update(key)
    .digest();
}

/** Inputs to the transaction-only SPHINCS+ signer. @public */
export interface SphincsLockSignerOptions {
  readonly publicKey: BytesLike;
  /**
   * Sign the supplied raw 32-byte digest using pure SLH-DSA-SHA2-128s with an
   * empty context. Return the 7,856-byte signature, not a witness or prehash.
   * Omit for a watch-only signer that can also prepare transactions.
   */
  readonly signDigest?: (digest: Uint8Array) => BytesLike | Promise<BytesLike>;
}

function writeBytes(hasher: HasherCkb, value: BytesLike): void {
  const bytes = bytesFrom(value);
  hasher.update(numLeToBytes(bytes.length, 4)).update(bytes);
}

function writeBytesOpt(hasher: HasherCkb, value: Hex | undefined): void {
  // Molecule BytesOpt is empty for None and Uint32(length) + bytes for Some,
  // even when the inner Bytes is empty. Hash its length as another Uint32.
  if (value === undefined) {
    hasher.update(numLeToBytes(0, 4));
    return;
  }
  const bytes = bytesFrom(value);
  hasher
    .update(numLeToBytes(bytes.length + 4, 4))
    .update(numLeToBytes(bytes.length, 4))
    .update(bytes);
}

function messageAll(
  transaction: Transaction,
  inputs: CellAny[],
  group: number[],
  witness: WitnessArgs,
): Uint8Array {
  // Matches ckb-fips205-utils at 082c0a19, including resolved data for every
  // input (not just this lock group) and Uint32-LE lengths (not SighashAll).
  const hasher = new HasherCkb(32, MESSAGE_PERSONAL).update(transaction.hash());
  for (const cell of inputs) {
    hasher.update(cell.cellOutput.toBytes());
    writeBytes(hasher, cell.outputData);
  }
  writeBytesOpt(hasher, witness.inputType);
  writeBytesOpt(hasher, witness.outputType);
  for (const i of group.slice(1)) {
    const raw = transaction.witnesses[i];
    if (raw !== undefined) {
      writeBytes(hasher, raw);
    }
  }
  for (const raw of transaction.witnesses.slice(transaction.inputs.length)) {
    writeBytes(hasher, raw);
  }
  return bytesFrom(hasher.digest());
}

/**
 * The deployed CKB SPHINCS+ lock, restricted to single-key SLH-DSA-SHA2-128s.
 * Arbitrary message signatures and multisig are not supported.
 * @public
 */
export class SignerCkbSphincs extends Signer {
  private readonly publicKey: Hex;
  private readonly args: Hex;
  private readonly signDigest?: SphincsLockSignerOptions["signDigest"];

  constructor(
    client: Client,
    { publicKey, signDigest }: SphincsLockSignerOptions,
  ) {
    super(client);
    this.publicKey = hexFrom(publicKey);
    this.args = sphincsLockArgs(this.publicKey);
    this.signDigest = signDigest;
  }

  get type(): SignerType {
    return SignerType.CKB;
  }

  get signType(): SignerSignType {
    // No arbitrary-message signing protocol is exposed for this signer.
    return SignerSignType.Unknown;
  }

  async connect(): Promise<void> {}

  async isConnected(): Promise<boolean> {
    return true;
  }

  async getInternalAddress(): Promise<string> {
    return this.getRecommendedAddress();
  }

  private async getDeployment() {
    const { codeHash, hashType, cellDeps } = await this.client.getKnownScript(
      KnownScript.Sphincs,
    );
    // The registered VM v1 deployment can also run under VM v2. Prefer that
    // address while continuing to discover and spend cells locked with data1.
    const lock = Script.from({ codeHash, hashType, args: this.args });
    return {
      locks:
        hashType === "data1"
          ? [
              Script.from({ codeHash, hashType: "data2", args: this.args }),
              lock,
            ]
          : [lock],
      cellDeps,
    };
  }

  async getAddressObjs(): Promise<Address[]> {
    const { locks } = await this.getDeployment();
    return locks.map((script) =>
      Address.from({ prefix: this.client.addressPrefix, script }),
    );
  }

  private async resolveInputs(tx: Transaction): Promise<CellAny[]> {
    // The Cell cache and attached input metadata may come from an indexer
    // request without data. Read the immutable, full previous transaction
    // instead and verify its raw hash before using the output bytes.
    const previous = new Map<Hex, Promise<Transaction | undefined>>();
    return Promise.all(
      tx.inputs.map(async (input) => {
        const { txHash, index } = input.previousOutput;
        let pending = previous.get(txHash);
        if (!pending) {
          pending = (async () => {
            const cached =
              await this.client.cache.getTransactionResponse(txHash);
            if (cached?.transaction.hash() === txHash) {
              return cached.transaction;
            }
            const result = await this.client.getTransaction(txHash);
            return result?.transaction.hash() === txHash
              ? result.transaction
              : undefined;
          })();
          previous.set(txHash, pending);
        }
        const output = (await pending)?.getOutput(index);
        if (!output) {
          throw new Error(
            `Unable to resolve SPHINCS+ input ${txHash}:${index}`,
          );
        }
        input.cellOutput = output.cellOutput.clone();
        input.outputData = output.outputData;
        return output;
      }),
    );
  }

  private getGroups(inputs: CellAny[], locks: Script[]): number[][] {
    const groups = new Map<number, number[]>();
    inputs.forEach(({ cellOutput }, i) => {
      const match = locks.findIndex((script) => cellOutput.lock.eq(script));
      if (match === -1) {
        return;
      }
      const group = groups.get(match);
      if (group) {
        group.push(i);
      } else {
        groups.set(match, [i]);
      }
    });
    return [...groups.values()];
  }

  private witnessLockPrefix(): string {
    return WITNESS_PREFIX + this.publicKey.slice(2);
  }

  override async prepareTransaction(
    txLike: TransactionLike,
  ): Promise<Transaction> {
    const tx = Transaction.from(txLike).clone();
    const { locks, cellDeps } = await this.getDeployment();
    const groups = this.getGroups(await this.resolveInputs(tx), locks);
    if (!groups.length) {
      return tx;
    }
    await tx.addCellDepInfos(this.client, cellDeps);
    const placeholder = hexFrom(
      this.witnessLockPrefix() + "00".repeat(SIGNATURE_SIZE),
    );
    for (const [first] of groups) {
      const witness = tx.getWitnessArgsUnsafe(first) ?? WitnessArgs.from({});
      witness.lock = placeholder;
      tx.setWitnessArgs(first, witness);
    }
    return tx;
  }

  override async signOnlyTransaction(
    txLike: TransactionLike,
  ): Promise<Transaction> {
    const tx = Transaction.from(txLike).clone();
    const inputs = await this.resolveInputs(tx);
    const { locks, cellDeps } = await this.getDeployment();
    const groups = this.getGroups(inputs, locks);
    if (!groups.length) {
      return tx;
    }
    if (!this.signDigest) {
      throw new Error("No SPHINCS+ signing backend is available");
    }
    const requiredDeps = await this.client.getCellDeps(cellDeps);
    if (
      !requiredDeps.length ||
      requiredDeps.some(
        (required) => !tx.cellDeps.some((dep) => dep.eq(required)),
      )
    ) {
      throw new Error(
        "Prepare the transaction with the SPHINCS+ signer before signing",
      );
    }
    const prefix = this.witnessLockPrefix();
    // Check every group before requesting any signatures. A group signs all
    // resolved previous outputs, but only its own group witnesses and extras.
    const jobs = groups.map((group) => {
      const [first] = group;
      const witness = tx.getWitnessArgsUnsafe(first);
      if (
        !witness?.lock?.startsWith(prefix) ||
        bytesFrom(witness.lock).length !== LOCK_SIZE
      ) {
        throw new Error(
          "Prepare the transaction with the SPHINCS+ signer before signing",
        );
      }
      return { digest: messageAll(tx, inputs, group, witness), first, witness };
    });
    for (const { digest, first, witness } of jobs) {
      const signature = bytesFrom(await this.signDigest(digest));
      if (signature.length !== SIGNATURE_SIZE) {
        throw new Error("An SLH-DSA-SHA2-128s signature must be 7,856 bytes");
      }
      witness.lock = hexFrom(prefix + hexFrom(signature).slice(2));
      tx.setWitnessArgs(first, witness);
    }
    return tx;
  }
}
