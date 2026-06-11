# Regev Lattice Payment Channel (`regev-balance` branch)

This branch is the Regev-encryption variant of the SIS lattice payment
channel prototype: every hidden balance is a Regev (Ring-LWE) ciphertext
proven with [`leohio/regv-plonky3`](https://github.com/leohio/regv-plonky3).
Its **transfer proof** shows, in one STARK instance, that three ciphertexts
`(before, delta, after)` are well-formed encryptions and that
`before = after + delta` as n-bit integers — so conservation and
no-underflow are verifiable by any third party, exactly as the additive
homomorphism of the SIS commitments provided on `main`. The design delta is
documented in [docs/regev-design-spec.md](docs/regev-design-spec.md).

The current workspace includes:

- `channel-signature`: channel-level state signing and signature verification
- `channel-types`: shared channel state and hashing types (Regev balance ciphertexts)
- `regev-adapter`: a thin adapter around `regev_plonky3` (encryption, transfer proofs, witness checks)
- `channel-state`: two-phase off-chain transfer construction (propose/accept) and bundle verification
- `sphincsplus-adapter`: Rust FFI wrapper around the imported Poseidon SPHINCS+ reference code

The upstream proof dependency is pinned to:

- `leohio/regv-plonky3`
- revision `2e35fe25b1e7638e9b4f341b53eefda5803366cd`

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

## Reference proving cost

From the pinned `regv-plonky3` README (n = 1024): a transfer instance
proves in ~7.3 ms — cheaper than three separate encryption proofs. A
payment carries two such proofs (sender's and receiver's).
