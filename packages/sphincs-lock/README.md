# CCC SPHINCS+ lock adapter

An optional CKB transaction signer for Nervos's deployed
[SPHINCS+ lock](https://github.com/nervosnetwork/quantum-resistant-lock-script/tree/082c0a19ce4e0b2c0b00f7b46f423f59a30afc71),
initially limited to **single-key SLH-DSA-SHA2-128s** (FIPS 205).

```ts
import { ClientPublicTestnet } from "@ckb-ccc/core";
import { SignerCkbSphincs } from "@ckb-ccc/sphincs-lock";

const clientOwner = ClientPublicTestnet.open();
const signer = new SignerCkbSphincs(clientOwner.value, {
  publicKey: backend.publicKey,
  signDigest: (digest) => backend.signDigest(digest),
});
// Dispose clientOwner when the client is no longer needed.
```

The example's `backend` is application-provided. It must sign the raw
32-byte digest with pure SLH-DSA-SHA2-128s and an empty context, returning only
the 7,856-byte signature. This package does not generate, store, or recover keys
and does not implement the signature primitive itself. Without `signDigest`,
the signer can still derive the addresses, query cells, and prepare transactions.

The signer reads the deployment from the client's `KnownScript.Sphincs` entry,
just like other known CKB scripts. The public testnet client tracks both
`data2` and `data1` for the same key and recommends `data2` for receive and
change. The public mainnet client uses the upstream `type` deployment.

For a custom network, register its trusted deployment under
`KnownScript.Sphincs` in the client's `scripts` configuration. A `data1`
entry assumes the registered verifier also runs under VM v2 and tracks both
address forms; a `data2` or `type` entry tracks just that form.

`prepareTransaction` adds the deployment's code cell dep and sizes the first
witness of each matching lock group before CCC estimates fees. Once inputs,
outputs, dependencies and non-signature witness fields are final, call
`signOnlyTransaction` (or use CCC's `signTransaction` to prepare then sign).
The digest uses `CKB_TX_MESSAGE_ALL`, including all resolved previous outputs
and their data. The client must be able to retrieve full previous transactions
by hash, even if an indexer omitted cell data. With multiple lock groups,
prepare every group before collecting signatures. A CKB RPC may require callers
to select its custom-lock output policy explicitly.

Arbitrary message signatures, multisig, other parameter sets and account
migration are out of scope.
