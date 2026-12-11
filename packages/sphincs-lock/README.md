# CCC SPHINCS+ lock adapter

An optional CKB transaction signer for Nervos's deployed
[SPHINCS+ lock](https://github.com/nervosnetwork/quantum-resistant-lock-script/tree/082c0a19ce4e0b2c0b00f7b46f423f59a30afc71),
initially limited to **single-key SLH-DSA-SHA2-128s** (FIPS 205).

```ts
import { ClientPublicTestnet } from "@ckb-ccc/core";
import {
  SignerCkbSphincs,
  SPHINCS_LOCK_TESTNET_DEPLOYMENTS,
} from "@ckb-ccc/sphincs-lock";

const signer = new SignerCkbSphincs(new ClientPublicTestnet(), {
  deployments: SPHINCS_LOCK_TESTNET_DEPLOYMENTS,
  publicKey: backend.publicKey,
  signDigest: (digest) => backend.signDigest(digest),
});
```

The example's `backend` is application-provided. It must sign the raw
32-byte digest with pure SLH-DSA-SHA2-128s and an empty context, returning only
the 7,856-byte signature. This package does not generate, store, or recover keys
and does not implement the signature primitive itself. Without `signDigest`,
the signer can still derive the addresses, query cells, and prepare transactions.

The dual testnet preset exposes both `data2` and `data1` addresses for the
same key and signs both if they appear in the same transaction. `data2`
is the recommended receive/change address; existing `data1` cells remain
spendable without migrating them first. Both hash types refer to the same
deployed testnet code cell. For single-address mode, pass
`deployment: SPHINCS_LOCK_TESTNET_DATA1` (the legacy
`SPHINCS_LOCK_TESTNET` name is an alias), `SPHINCS_LOCK_TESTNET_DATA2`, or
`SPHINCS_LOCK_MAINNET` for the upstream mainnet type-hash deployment.

`prepareTransaction` adds the deployment's code cell dep and sizes the first
witness of each matching lock group before CCC estimates fees. Once inputs,
outputs, dependencies and non-signature witness fields are final, call
`signOnlyTransaction` (or use CCC's `signTransaction` to prepare then sign).
The digest uses `CKB_TX_MESSAGE_ALL`, including all resolved previous outputs
and their data. The client must be able to retrieve full previous transactions
by hash, even if an indexer omitted cell data. With multiple lock groups,
prepare every group before collecting
signatures. Custom lock deployments such as OffCKB may be supplied explicitly;
only use trusted deployment metadata. A CKB RPC may require callers to select
its custom-lock output policy explicitly rather than using the default policy.

Arbitrary message signatures, multisig, other parameter sets and account
migration are out of scope.
