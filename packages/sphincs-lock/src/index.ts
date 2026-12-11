import {
  Address,
  bytesFrom,
  type BytesLike,
  type CellAny,
  CellDep,
  type CellDepLike,
  type Client,
  ClientPublicMainnet,
  ClientPublicTestnet,
  HasherCkb,
  type Hex,
  hexFrom,
  type HexLike,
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

/** An explicit deployment of the CKB SPHINCS+ lock. @public */
export interface SphincsLockDeployment {
  readonly addressPrefix?: Client["addressPrefix"];
  readonly codeHash: HexLike;
  readonly hashType: Script["hashType"];
  readonly cellDep: CellDepLike;
}

/** CKB mainnet deployment documented in the upstream lock repository. @public */
export const SPHINCS_LOCK_MAINNET = Object.freeze({
  addressPrefix: "ckb",
  codeHash:
    "0x302d35982f865ebcbedb9a9360e40530ed32adb8e10b42fbbe70d8312ff7cedf",
  hashType: "type",
  cellDep: Object.freeze({
    outPoint: Object.freeze({
      txHash:
        "0x4598d00df2f3dc8bc40eee38689a539c94f6cc3720b7a2a6746736daa60f500a",
      index: 0,
    }),
    depType: "code",
  }),
} satisfies SphincsLockDeployment);

/** CKB testnet data1 deployment documented in the upstream lock repository. @public */
export const SPHINCS_LOCK_TESTNET_DATA1 = Object.freeze({
  addressPrefix: "ckt",
  codeHash:
    "0x147ecbb5c5127d982ee1362d2c2bb4267803da2eb006d150e88af6caaa0a7eaf",
  hashType: "data1",
  cellDep: Object.freeze({
    outPoint: Object.freeze({
      txHash:
        "0x631d9a6049fb1fc3790e89d9daf35abe535b5e754cd8c3404319319710f0b106",
      index: 0,
    }),
    depType: "code",
  }),
} satisfies SphincsLockDeployment);

/**
 * Convenient data2 (CKB VM v2) address for the same testnet code cell.
 * @public
 */
export const SPHINCS_LOCK_TESTNET_DATA2 = Object.freeze({
  ...SPHINCS_LOCK_TESTNET_DATA1,
  hashType: "data2",
} satisfies SphincsLockDeployment);

/** Legacy name for the explicit data1 deployment. @public */
export const SPHINCS_LOCK_TESTNET = SPHINCS_LOCK_TESTNET_DATA1;

/** Both testnet address forms, with data2 recommended for receive and change. @public */
export const SPHINCS_LOCK_TESTNET_DEPLOYMENTS = Object.freeze([
  SPHINCS_LOCK_TESTNET_DATA2,
  SPHINCS_LOCK_TESTNET_DATA1,
] as const);

/** Produce the single-key SLH-DSA-SHA2-128s CKB lock args. @public */
export function sphincsLockArgs(publicKey: BytesLike): Hex {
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
  /** Override the public client's default, or select a custom deployment. */
  readonly deployment?: SphincsLockDeployment;
  readonly deployments?: never;
  /**
   * Sign the supplied raw 32-byte digest using pure SLH-DSA-SHA2-128s with an
   * empty context. Return the 7,856-byte signature, not a witness or prehash.
   * Omit for a watch-only signer that can also prepare transactions.
   */
  readonly signDigest?: (digest: Uint8Array) => BytesLike | Promise<BytesLike>;
}

/**
 * Track several lock deployments for one public key. The first is recommended
 * for new receive and change outputs.
 * @public
 */
export interface SphincsLockMultiSignerOptions extends Omit<
  SphincsLockSignerOptions,
  "deployment" | "deployments"
> {
  readonly deployment?: never;
  readonly deployments: readonly [
    SphincsLockDeployment,
    ...SphincsLockDeployment[],
  ];
}

function getDefaultDeployments(
  client: Client,
): readonly SphincsLockDeployment[] {
  if (client instanceof ClientPublicTestnet) {
    return SPHINCS_LOCK_TESTNET_DEPLOYMENTS;
  }
  if (client instanceof ClientPublicMainnet) {
    return [SPHINCS_LOCK_MAINNET];
  }
  throw new Error("Specify a SPHINCS+ deployment for a custom CKB client");
}

type ConfiguredLock = { script: Script; cellDep: CellDep };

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
  readonly publicKey: Hex;
  private readonly locks: ConfiguredLock[];
  private readonly signDigest?: SphincsLockSignerOptions["signDigest"];

  constructor(
    client: Client,
    options: SphincsLockSignerOptions | SphincsLockMultiSignerOptions,
  ) {
    super(client);
    const {
      publicKey,
      signDigest,
      deployment,
      deployments: overrides,
    } = options;
    if (
      overrides !== undefined &&
      (deployment !== undefined ||
        !Array.isArray(overrides) ||
        overrides.length === 0)
    ) {
      throw new Error(
        "Specify a single SPHINCS+ deployment or a nonempty list",
      );
    }
    const deployments =
      overrides ??
      (deployment === undefined ? getDefaultDeployments(client) : [deployment]);
    this.publicKey = hexFrom(publicKey);
    const args = sphincsLockArgs(this.publicKey);
    this.locks = [];
    for (const deployment of deployments) {
      if (
        deployment.addressPrefix !== undefined &&
        deployment.addressPrefix !== client.addressPrefix
      ) {
        throw new Error("The SPHINCS+ deployment does not match the client");
      }
      const script = Script.from({
        codeHash: deployment.codeHash,
        hashType: deployment.hashType,
        args,
      });
      if (this.locks.some((lock) => lock.script.eq(script))) {
        throw new Error("Duplicate SPHINCS+ deployment script");
      }
      const cellDep = CellDep.from(deployment.cellDep).clone();
      this.locks.push({ script, cellDep });
    }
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

  async getAddressObjs(): Promise<Address[]> {
    return this.locks.map(({ script }) =>
      Address.from({
        prefix: this.client.addressPrefix,
        script: script.clone(),
      }),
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

  private getGroups(inputs: CellAny[]): Map<ConfiguredLock, number[]> {
    const groups = new Map<ConfiguredLock, number[]>();
    inputs.forEach(({ cellOutput }, i) => {
      const match = this.locks.find(({ script }) => cellOutput.lock.eq(script));
      if (!match) {
        return;
      }
      const group = groups.get(match);
      if (group) {
        group.push(i);
      } else {
        groups.set(match, [i]);
      }
    });
    return groups;
  }

  private witnessLockPrefix(): string {
    return WITNESS_PREFIX + this.publicKey.slice(2);
  }

  override async prepareTransaction(
    txLike: TransactionLike,
  ): Promise<Transaction> {
    const tx = Transaction.from(txLike).clone();
    const groups = this.getGroups(await this.resolveInputs(tx));
    const placeholder = hexFrom(
      this.witnessLockPrefix() + "00".repeat(SIGNATURE_SIZE),
    );
    for (const [{ cellDep }, [first]] of groups) {
      tx.addCellDeps(cellDep.clone());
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
    const groups = this.getGroups(inputs);
    if (!groups.size) {
      return tx;
    }
    if (!this.signDigest) {
      throw new Error("No SPHINCS+ signing backend is available");
    }
    const prefix = this.witnessLockPrefix();
    // Check every group before requesting any signatures. A group signs all
    // resolved previous outputs, but only its own group witnesses and extras.
    const jobs = Array.from(groups, ([{ cellDep }, group]) => {
      const [first] = group;
      const witness = tx.getWitnessArgsUnsafe(first);
      if (
        !tx.cellDeps.some((dep) => dep.eq(cellDep)) ||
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
