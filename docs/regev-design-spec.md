# Regev-Balance Variant — Design Spec

This document describes the `regev-balance` variant of the multi-party
payment channel. It replaces the SIS-hash balance commitments
(`sis_amount_stark`) with Regev (Ring-LWE) balance ciphertexts proven with
[`regev_plonky3`](https://github.com/leohio/regv-plonky3), built around its
**transfer proof** (`prove_transfers`). Everything not covered here
(signatures, state hashing, signer sets, on-chain flow) is unchanged from
`design-spec.md`.

## 1. Balance Representation

- Every participant leaf stores a `BalanceCiphertext`: a Regev ciphertext
  `(c1, c2)` over `Z_q[x]/(x^n + 1)` with `q` = the BabyBear prime
  (`2^31 - 2^27 + 1`).
- The balance value is encoded as **little-endian bits** over the message
  coefficients (`encode_value_message`), so any `u64` amount fits for
  `n ≥ 64`. There is no per-leaf balance cap beyond `u64`.
- All ciphertexts are encrypted under one **channel-wide encryption key**
  `(a, b = a·s + e)` generated at channel setup. The decryption key is not
  needed to operate the channel — owners track their balances through the
  encryption witnesses — so it can be discarded at setup or escrowed with an
  auditor.
- Channel-wide proof parameters: ring dimension `n` (1024 or 2048 in
  production; the security note in `regev_plonky3::params` applies) and the
  STARK configuration (`SecurityLevel`).

## 2. The Transfer Proof

One `regev_plonky3` transfer instance takes three ciphertexts
`(before, delta, after)` under the channel key and proves, in a single
STARK:

1. **Well-formedness** of all three (ternary `r`, CBD(2) noise, binary
   message bits) — so each is a valid encryption of a definite value.
2. **Conservation**: `before = after + delta` **as n-bit integers**, via a
   ripple-carry column with the final carry forced to zero. The equation
   holds over the integers — no wraparound, and since `after` and `delta`
   are committed bit vectors they are non-negative, so **underflow is
   impossible by construction**. No separate range proof is needed.

The verifier checks the proof against the three *public* ciphertexts, which
is what restores the property the SIS homomorphism used to give: third
parties verify the arithmetic link between old and new balances without
learning any value.

## 3. Transfer Flow (two-phase)

A payment produces two transfer proofs sharing one amount ciphertext:

1. **Propose (sender)** — `propose_transfer_update`
   - Verify own witness against own leaf; compute `after = before − delta`
     (overdraft rejected).
   - Freshly encrypt `delta` and `after`, then prove the triple
     **(prev sender leaf, amount, new sender leaf)**.
   - Hand the receiver a `ReceiverWitnessShare`: `delta` plus the complete
     encryption randomness (`r`, `e1u/e1v`, `e2u/e2v`) of the amount
     ciphertext.
2. **Accept (receiver)** — `accept_transfer_update`
   - Deterministically re-encrypt the share and require it to equal the
     published amount ciphertext; the rebuilt witness (including the
     recomputed quotients `k1, k2`) feeds the receiver's own proof.
   - Verify the sender's transfer proof, encrypt own `after = before +
     delta`, and prove the triple **(new receiver leaf, amount, prev
     receiver leaf)** — the same conservation AIR with roles
     `before := new`, `after := old` proves the addition.
   - Assemble the `UpdateProposalBundle` and next state.
3. **Validate (everyone)** — `verify_update_bundle`
   - Metadata, version and previous-state-hash checks as before.
   - Only the sender and receiver leaves changed; all other leaves are
     byte-identical.
   - The sender proof verifies against
     `(prev_state[sender], amount, next[sender])` and the receiver proof
     against `(next[receiver], amount, prev_state[receiver])`. Both bind to
     the **signed previous state** and to the **same amount ciphertext**, so
     the sender lost exactly what the receiver gained.

The receiver still participates in building the update (only they can
re-encrypt their own balance), but conservation no longer rests on their
signature — any verifier checks it directly, so the signer policy of the
base spec (consensus signer set plus sender) applies unchanged.

## 4. Trust Model — parity with SIS restored

| Property | SIS variant | Regev variant |
|---|---|---|
| Balance hiding | commitment hiding | Ring-LWE ciphertext (use `zk_config` for proof-side hiding) |
| Non-negative balances | sender post-balance range proof | committed bit vectors + exact ripple-carry (no range proof needed) |
| `after = before ± delta` checkable by third parties | yes (homomorphic commitment arithmetic) | **yes** (transfer proofs bound to the signed previous state) |
| Balance range | `< 2^64` | `u64` (n-bit in-circuit, `n ≥ 64`) |
| Amount privacy | sender + receiver only | sender + receiver only |

The scheme is also value-level additively homomorphic now
(`Δ = q/256` digit encoding; `add_ciphertexts`/`decrypt_value`), which the
channel does not need for transfers but which the close flow can exploit:
the homomorphic sum of all final leaves is a valid encryption of the channel
total, and the sum of the participants' witnesses opens it — a natural
implementation path for the on-chain total-balance verifier.

## 5. Parameters and Costs

- Per transfer: two single-instance transfer proofs (sender's and
  receiver's). Upstream benchmark (n = 1024): ~7.3 ms per transfer
  instance — cheaper than three separate encryption proofs.
- Proving requires the prover to hold the `before` witness, so each
  participant must retain the `HiddenAmountWitness` of their current leaf
  (returned by propose/accept) — losing it means losing the ability to
  spend, exactly like losing the SIS opening randomness.
- The STARK configuration (`SecurityLevel::Production` ≈ 100-bit
  conjectured) must be agreed channel-wide.
- The default configuration is succinct but not zero-knowledge; swap the
  adapter's configuration alias to `zk_config` when the proof itself must
  leak nothing about the witness.

## 6. Crate Map

| Crate | Change vs. `main` |
|---|---|
| `channel-types` | `LatticeCommitment`/`LatticeRandomness` → `BalanceCiphertext`, `ChannelEncryptionKey`; new `TransferProposal`; bundle carries two transfer proofs; `ReceiverWitnessShare` carries the amount encryption randomness; hash domains bumped |
| `regev-adapter` (replaces `proof-adapter`) | wraps `regev_plonky3`: keygen, encryption, `prove_transfer`/`verify_transfer_proof`, witness/share re-encryption checks (incl. quotient recomputation), balance arithmetic guards, audit decryption |
| `channel-state` | two-phase `propose_transfer_update` / `accept_transfer_update`, `verify_update_bundle` with third-party conservation checks |
| `channel-signature` | unchanged (signs the same state hash shape) |
| `sphincsplus-adapter` | unchanged |
