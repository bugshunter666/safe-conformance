# safe-conformance

An independent conformance harness for Safe transaction hashing and signature
packing. It computes the hash a Safe contract will verify, and it checks that a
packed signature blob is structurally valid **before** it is broadcast.

Integrators keep shipping the same two bugs: a SafeTx hash that differs from
what the Safe will verify (wrong field order, wrong chain id, a `data` field
hashed the wrong way), and a signature blob that is malformed for one of the
four Safe signature types. Both are cheap to catch offline and expensive to
catch after owners have signed.

## What it checks

* **Hashing** follows `Safe.sol` exactly: `keccak256(0x1901 || domainSeparator ||
  structHash)` with `SAFE_TX_TYPEHASH` and `DOMAIN_SEPARATOR_TYPEHASH` as the
  on-chain constants, and `keccak256(data)` for the bytes field.
* **Signatures** are walked as 65-byte records with the type selected by `v`:
  `v = 0` contract signature (EIP-1271, `r` is an offset into appended data),
  `v = 1` approved hash (`r` is the owner address, `s` must be zero),
  `v > 30` `eth_sign`, `27/28` plain ECDSA. Contract-signature offsets and
  lengths are bounds-checked, and owner ordering is checked because Safe
  requires ascending signer addresses.

## Usage

Run the whole suite with one command:

```bash
make test
```

Equivalent without make: `python3 -m pip install -r requirements.txt && python3 -m unittest discover -s tests`.

The CLI:

```bash
python3 -m safetx.cli hash tx.json --chain-id 1 --safe 0x1111111111111111111111111111111111111111
python3 -m safetx.cli sigs 0x<65-byte-record>...
```

`tx.json` uses the field names of the Safe transaction service (`to`, `value`,
`data`, `operation`, `safeTxGas`, `baseGas`, `gasPrice`, `gasToken`,
`refundReceiver`, `nonce`), so a transaction pulled from
`safe-transaction-*.safe.global` can be fed in unchanged.

Both commands exit non-zero on a failed check, so they drop into CI as is.

## Status

* 26 unit tests, all green: type-hash constants recomputed from the type
  strings, hand-built preimages for the struct hash and the final hash, field
  sensitivity, signature-type parsing, malformed blobs, and owner ordering.
* **Checked against real mainnet data.** `tests/fixtures/mainnet_txs.json` holds
  three executed transactions of a live Safe
  (`0x849D52316331967b6fF1198e5E32A0eB168D039d`) captured from the public Safe
  Transaction Service on 2026-12-24. Our hash equals the `safeTxHash` the
  service records for all three, including a `DELEGATECALL` (`operation = 1`).
* The hashing layout is transcribed from `Safe.sol` (`execTransaction`'s
  assembly) and the type hashes are asserted against the constants deployed in
  that contract.
* Not yet included: vectors from the other four chains (Ethereum is covered),
  and signature recovery with `ecrecover`, which needs a secp256k1 library.

## License

MIT.
