# Lattice Payment Channel

A prototype multi-party payment channel with post-quantum, lattice-based
private balances and Poseidon SPHINCS+ state signatures. The repository hosts
two interchangeable balance backends on separate branches:

- **`main`** — balances are SIS-hash commitments proven with
  [`InternetMaximalism/SIS-lattice-private-balance`](https://github.com/InternetMaximalism/SIS-lattice-private-balance)
  (`sis_amount_stark`). Conservation is checked through the additive
  homomorphism of the commitments.
- **`regev-balance`** (this branch) — balances are Regev (Ring-LWE)
  ciphertexts proven with
  [`leohio/regv-plonky3`](https://github.com/leohio/regv-plonky3). Its
  **transfer proof** shows, in one STARK instance, that three ciphertexts
  `(before, delta, after)` are well-formed encryptions and that
  `before = after + delta` as n-bit integers — so conservation and
  no-underflow are verifiable by any third party, just as the SIS
  homomorphism provides on `main`. The design delta is documented in
  [docs/regev-design-spec.md](docs/regev-design-spec.md).

## Workspace

- `channel-signature`: channel-level state signing and signature verification
- `channel-types`: shared channel state and hashing types (Regev balance ciphertexts)
- `regev-adapter`: a thin adapter around `regev_plonky3` (encryption, transfer proofs, witness checks)
- `channel-state`: two-phase off-chain transfer construction (propose/accept) and bundle verification
- `sphincsplus-adapter`: Rust FFI wrapper around the imported Poseidon SPHINCS+ reference code

## Dependencies

The balance-proof dependency is pinned to:

- `leohio/regv-plonky3`
- revision `377dfc2fbd642f75e6f065c1e546ad1d48fc5d35`

The state-signature dependency is imported as a pinned git submodule:

- `leohio/sphincsplus`
- branch `codex/request-review-for-poseidon-backend-branch`
- commit `6fd3d52459b6575254798006bb759e681945d0a7`

The current signing path uses Poseidon-based `SPHINCS+-128s` detached signatures over the 32-byte `state_signing_hash`.

## How a transfer works

1. **Propose (sender)**: freshly encrypt the transfer amount and the
   sender's post-transfer balance, then prove the triple
   `(prev sender leaf, amount, new sender leaf)` with one transfer STARK.
   The receiver gets a witness share opening the amount ciphertext.
2. **Accept (receiver)**: re-encrypt the share to confirm the published
   amount, verify the sender's proof, encrypt the receiver's new balance,
   and prove `(new receiver leaf, amount, prev receiver leaf)` — i.e.
   `new = old + delta` — completing the update bundle.
3. **Verify (everyone)**: both transfer proofs are checked against the
   previous signed state's leaves and the shared amount ciphertext, and all
   other leaves must be byte-identical. Conservation is third-party
   verifiable, so the base signer policy (consensus set plus sender)
   applies; no range proofs or balance caps are involved, and balances span
   the full `u64` range.

## Build & test

```sh
cargo build
cargo test
```

## Reference proving cost

From the pinned `regv-plonky3` README (n = 1024, batch of 8): a transfer
instance (3 ciphertexts + conservation) proves in ~4.5 ms/tx and verifies in
~3.6 ms/tx, ~90 KB/tx — cheaper than three separate encryption proofs. A
payment carries two such proofs (sender's and receiver's).
