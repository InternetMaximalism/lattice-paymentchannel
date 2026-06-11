# Regev Lattice Payment Channel (`regev-balance` branch)

This branch is the Regev-encryption variant of the SIS lattice payment
channel prototype: every hidden balance is a Regev (Ring-LWE) ciphertext
proven with [`leohio/regv-plonky3`](https://github.com/leohio/regv-plonky3),
using its bundled plaintext range proof in place of the SIS amount proof.
The original SIS-based version lives on `main`; the design delta is
documented in [docs/regev-design-spec.md](docs/regev-design-spec.md).

The current workspace includes:

- `channel-signature`: channel-level state signing and signature verification
- `channel-types`: shared channel state and hashing types (Regev balance ciphertexts)
- `regev-adapter`: a thin adapter around `regev_plonky3` (encryption, batched encryption-plus-range proofs, witness checks)
- `channel-state`: two-phase off-chain transfer construction (propose/accept) and bundle verification
- `sphincsplus-adapter`: Rust FFI wrapper around the imported Poseidon SPHINCS+ reference code

The upstream proof dependency is pinned to:

- `leohio/regv-plonky3`
- revision `14ad540b696d33eaefbf5ad0a5b30408d35151e0`

The state-signature dependency is imported as a pinned git submodule:

- `leohio/sphincsplus`
- branch `codex/request-review-for-poseidon-backend-branch`
- commit `6fd3d52459b6575254798006bb759e681945d0a7`

The current signing path uses Poseidon-based `SPHINCS+-128s` detached signatures over the 32-byte `state_signing_hash`.

## How a transfer works

1. **Propose (sender)**: freshly encrypt the transfer amount and the
   sender's post-transfer balance, prove both well-formed and in `[0, bound)`
   with one batched STARK, and hand the receiver a witness share opening the
   amount ciphertext.
2. **Accept (receiver)**: re-encrypt the share to confirm the published
   amount, verify the sender's proof, encrypt the receiver's new balance
   with its own proof, and complete the update bundle.
3. **Verify (everyone)**: check that only the sender/receiver leaves
   changed and that every new ciphertext carries a valid
   encryption-plus-range proof; then sign. Sender and receiver signatures
   are both required, since the value-level link `after = before ± delta`
   is checked by the two parties that know the openings (see the design
   spec's trust-model section).

## Reference proving cost

From the pinned `regv-plonky3` README (n = 1024, batched): roughly 5 ms and
33 KB per ciphertext, +1 ms / +2 KB with the range proof enabled. A transfer
carries one two-instance proof (sender) and one single-instance proof
(receiver). Balances are capped at `2^value_bits − 1` with
`value_bits ≤ 29`.
