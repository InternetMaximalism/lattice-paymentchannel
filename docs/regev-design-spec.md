# Regev-Balance Variant — Design Spec

This document describes the `regev-balance` variant of the multi-party
payment channel. It replaces the SIS-hash balance commitments
(`sis_amount_stark`) with Regev (Ring-LWE) balance ciphertexts proven with
[`regev_plonky3`](https://github.com/leohio/regv-plonky3), including its
bundled plaintext range proof. Everything not covered here (signatures,
state hashing, signer sets, on-chain flow) is unchanged from
`design-spec.md`.

## 1. Balance Representation

- Every participant leaf stores a `BalanceCiphertext`: a Regev ciphertext
  `(c1, c2)` over `Z_q[x]/(x^n + 1)` with `q` = the BabyBear prime
  (`2^31 - 2^27 + 1`).
- The balance value is **bit-decomposed** into the low `value_bits` message
  coefficients (`value_bits ≤ 29`); the remaining coefficients are zero.
- All ciphertexts are encrypted under one **channel-wide encryption key**
  `(a, b = a·s + e)` generated at channel setup. The decryption key is not
  needed to operate the channel — owners track their balances through the
  encryption witnesses — so it can be discarded at setup or escrowed with an
  auditor.
- Channel-wide proof parameters: ring dimension `n` (1024 or 2048 in
  production; the security note in `regev_plonky3::params` applies),
  `value_bits`, and the exclusive bound `B ≤ 2^value_bits` (the channel
  capacity). Every balance and every transfer amount is proven to lie in
  `[0, B)`.

## 2. Proof Obligations

`regev_plonky3` proves, per ciphertext, in one STARK instance:

1. **Well-formedness**: `(c1, c2)` is a valid encryption of *some* binary
   message under the channel key (ternary `r`, CBD(2) noise).
2. **Range**: the integer encoded by the low `value_bits` bits lies in
   `[0, B)` — without revealing it.

Multiple ciphertexts batch into one proof (`p3-batch-stark`), so the
sender's two statements cost a single FRI opening.

## 3. Transfer Flow (two-phase)

The SIS design let the sender build the whole update alone, because
commitments were additively homomorphic (`C_recv_new = C_recv_old + A`).
Bit-encoded Regev ciphertexts do not add at the value level, so the receiver
participates in building the state:

1. **Propose (sender)** — `propose_transfer_update`
   - Verify own witness against own leaf; compute `after = before − delta`
     (underflow rejected).
   - Freshly encrypt `delta` and `after`; produce **one batched proof** for
     `[amount_ciphertext, sender_after_ciphertext]`.
   - Hand the receiver a `ReceiverWitnessShare`: `delta` plus the complete
     encryption randomness (`r`, `e1u/e1v`, `e2u/e2v`) of the amount
     ciphertext.
2. **Accept (receiver)** — `accept_transfer_update`
   - Deterministically re-encrypt the share and require it to equal the
     published amount ciphertext (so `delta` is exactly what was published).
   - Verify the sender's proof; compute `after = before + delta` (rejected
     if `≥ B`, which is the channel-cap overflow check).
   - Freshly encrypt own `after` with its own proof; assemble the
     `UpdateProposalBundle` and next state.
3. **Validate (everyone)** — `verify_update_bundle`
   - Metadata, version and previous-state-hash checks as before.
   - Only the sender and receiver leaves changed; all other leaves are
     byte-identical.
   - The sender proof verifies against `[amount, sender_after]`, the
     receiver proof against `[receiver_after]`. Both prove encryption
     well-formedness and `[0, B)` range, so no leaf can encode a negative or
     out-of-cap balance.

## 4. Trust Model — what changed vs. SIS

| Property | SIS variant | Regev variant |
|---|---|---|
| Balance hiding | commitment hiding | Ring-LWE ciphertext (use `zk_config` for proof-side hiding) |
| Non-negative balances | sender post-balance range proof | range proofs on every new ciphertext |
| Channel-cap overflow | `channel_cap` checks | range bound `B` enforced in-proof |
| `after = before ± delta` checkable by third parties | yes (homomorphic commitment arithmetic) | **no** — attested by sender and receiver |
| Amount privacy | sender + receiver only | sender + receiver only |

Because third parties can no longer recompute the arithmetic link between
the old and new ciphertexts, **the receiver becomes a required signer for
every payment update**, alongside the sender and the consensus signer set.
Each participant's balance only changes in transitions they themselves sign
(as sender or receiver), and the counterparty independently checks `delta`.
A sender–receiver pair colluding to inflate their combined balance is caught
at close by the on-chain total-balance verifier (assumption 2.1 of the base
spec), exactly as a stale-state attempt is caught by the challenge game.

Restoring third-party arithmetic checking is future work: a linkage AIR
proving bitwise `before = after + delta` (an addition-with-carry argument
over the three message polynomials, evaluated at the shared challenge point)
would slot into the same batch.

## 5. Parameters and Limits

- `value_bits ≤ 29` (BabyBear), so balances are capped at `2^29 − 1` per
  leaf in this variant — down from `2^64` in the SIS variant. Larger ranges
  need limb decomposition (future work upstream).
- Proof sizes/timings (n = 1024, from the `regev_plonky3` README): ~5 ms and
  ~33 KB per ciphertext batched, +1 ms / +2 KB for the range proof.
  A transfer carries one 2-instance proof (sender) and one 1-instance proof
  (receiver).
- The STARK configuration (`SecurityLevel::Production` ≈ 100-bit conjectured)
  must be agreed channel-wide; proofs from other configurations fail
  verification.
- The default configuration is succinct but not zero-knowledge; swap the
  adapter's configuration alias to `zk_config` when the proof itself must
  leak nothing about the witness.

## 6. Crate Map

| Crate | Change |
|---|---|
| `channel-types` | `LatticeCommitment`/`LatticeRandomness` → `BalanceCiphertext`, `ChannelEncryptionKey`; new `TransferProposal`; `ReceiverWitnessShare` now carries the amount encryption randomness; leaf/meta hash domains bumped to `v2` |
| `regev-adapter` (replaces `proof-adapter`) | wraps `regev_plonky3`: keygen, encrypt, batched prove/verify with range, witness/share re-encryption checks, balance arithmetic guards, audit decryption |
| `channel-state` | two-phase `propose_transfer_update` / `accept_transfer_update`, plus `verify_update_bundle` |
| `channel-signature` | unchanged (signs the same state hash shape) |
| `sphincsplus-adapter` | unchanged |
