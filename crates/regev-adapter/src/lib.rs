//! Wraps `regev_plonky3` behind a channel-focused API.
//!
//! Every hidden balance and transfer amount in the channel is a Regev
//! (Ring-LWE) ciphertext under the channel-wide encryption key, with the
//! value encoded as little-endian bits over the message coefficients.
//!
//! The workhorse is the upstream **transfer proof**: one STARK instance
//! proves that three ciphertexts `(before, delta, after)` are all
//! well-formed encryptions *and* that `before = after + delta` as n-bit
//! integers (ripple-carry, exact over the integers, so underflow is
//! impossible). This restores the third-party-verifiable conservation law
//! the SIS commitments provided homomorphically: a verifier checks the
//! sender's triple against the previous signed state and the receiver's
//! triple against the same amount ciphertext, with no range proofs and no
//! balance cap beyond `u64`.

use channel_types::{BalanceCiphertext, ChannelEncryptionKey, ReceiverWitnessShare};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use rand::Rng;
use regev_plonky3::ntt::full_poly_mul;
use regev_plonky3::regev::{F, centered_to_field};
use regev_plonky3::{
    Ciphertext, EncryptionWitness, PublicKey, RegevParams, RegevProof, RegevStarkConfig, SecretKey,
    Transfer, TransferWitness, decrypt_value, default_config, encode_value_message, encrypt,
    keygen, prove_transfers, test_config, verify_transfers,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RegevAdapterError {
    #[error("amount underflow")]
    AmountUnderflow,
    #[error("amount overflow")]
    AmountOverflow,
    #[error("transfer witness does not conserve value (before != after + delta)")]
    ConservationMismatch,
    #[error("witness does not match expected ciphertext")]
    CiphertextMismatch,
    #[error("ciphertext shape does not match the ring dimension")]
    CiphertextShapeMismatch,
    #[error("coefficient is not a canonical field element")]
    NonCanonicalCoefficient,
    #[error("encryption key shape is invalid (need a power-of-two ring dimension >= 64)")]
    KeyShapeMismatch,
    #[error("witness share randomness shape is invalid")]
    WitnessShareShapeMismatch,
    #[error("witness share randomness is out of range")]
    WitnessShareOutOfRange,
    #[error("proof serialization failed")]
    ProofSerialization,
    #[error("proof deserialization failed")]
    ProofDeserialization,
    #[error("proof verification failed: {0}")]
    ProofVerification(String),
}

/// Which STARK configuration to prove and verify against. Both sides of the
/// channel must agree on this.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecurityLevel {
    /// Few FRI queries, tiny grinding. NOT secure; tests only.
    Test,
    /// ~100-bit conjectured security (84 queries, 16-bit grinding).
    Production,
}

/// The opening of one balance or amount ciphertext: the hidden value plus
/// the full encryption witness. Held privately by the value's owner; also
/// the prover input for transfer proofs involving that ciphertext.
#[derive(Clone, Debug)]
pub struct HiddenAmountWitness {
    pub amount: u64,
    pub encryption: EncryptionWitness,
}

/// The channel-wide Regev decryption key. Channel operation never needs it;
/// it exists so a designated auditor (or a test) can open balances.
#[derive(Clone, Debug)]
pub struct ChannelDecryptionKey {
    pub s: Vec<i8>,
}

/// Precomputed proving/verification context shared by all participants.
pub struct PreparedChannelSystem {
    params: RegevParams,
    config: RegevStarkConfig,
    pk: PublicKey,
}

impl PreparedChannelSystem {
    pub fn ring_dimension(&self) -> usize {
        self.params.n
    }
}

fn channel_params(ring_dimension: usize) -> Result<RegevParams, RegevAdapterError> {
    // n >= 64 so any u64 amount fits in the message bits.
    if !ring_dimension.is_power_of_two() || ring_dimension < 64 {
        return Err(RegevAdapterError::KeyShapeMismatch);
    }
    Ok(RegevParams {
        n: ring_dimension,
        eta: 2,
        plain_bits: 8,
    })
}

/// Generate the channel-wide encryption key. The decryption key is not
/// needed to run the channel; discard it or hand it to an auditor.
pub fn generate_channel_encryption_key<R: Rng>(
    rng: &mut R,
    ring_dimension: usize,
) -> Result<(ChannelEncryptionKey, ChannelDecryptionKey), RegevAdapterError> {
    let params = channel_params(ring_dimension)?;
    let (pk, sk) = keygen(rng, &params);
    Ok((
        ChannelEncryptionKey {
            a: field_to_u32(&pk.a),
            b: field_to_u32(&pk.b),
        },
        ChannelDecryptionKey { s: sk.s },
    ))
}

pub fn prepare_channel_system(
    key: &ChannelEncryptionKey,
    security: SecurityLevel,
) -> Result<PreparedChannelSystem, RegevAdapterError> {
    let params = channel_params(key.a.len())?;
    if key.b.len() != params.n {
        return Err(RegevAdapterError::KeyShapeMismatch);
    }
    Ok(PreparedChannelSystem {
        params,
        config: match security {
            SecurityLevel::Test => test_config(),
            SecurityLevel::Production => default_config(),
        },
        pk: PublicKey {
            a: u32_to_field(&key.a)?,
            b: u32_to_field(&key.b)?,
        },
    })
}

fn field_to_u32(values: &[F]) -> Vec<u32> {
    values.iter().map(|x| x.as_canonical_u32()).collect()
}

fn u32_to_field(values: &[u32]) -> Result<Vec<F>, RegevAdapterError> {
    values
        .iter()
        .map(|&x| {
            if x < RegevParams::q() {
                Ok(F::from_u32(x))
            } else {
                Err(RegevAdapterError::NonCanonicalCoefficient)
            }
        })
        .collect()
}

fn ciphertext_to_plain(ciphertext: &Ciphertext) -> BalanceCiphertext {
    BalanceCiphertext {
        c1: field_to_u32(&ciphertext.c1),
        c2: field_to_u32(&ciphertext.c2),
    }
}

fn plain_to_ciphertext(
    system: &PreparedChannelSystem,
    plain: &BalanceCiphertext,
) -> Result<Ciphertext, RegevAdapterError> {
    if plain.c1.len() != system.params.n || plain.c2.len() != system.params.n {
        return Err(RegevAdapterError::CiphertextShapeMismatch);
    }
    Ok(Ciphertext {
        c1: u32_to_field(&plain.c1)?,
        c2: u32_to_field(&plain.c2)?,
    })
}

/// Encrypt `amount` under the channel key. The caller keeps the returned
/// witness private; the ciphertext is what goes into the state.
pub fn encrypt_amount<R: Rng>(
    rng: &mut R,
    system: &PreparedChannelSystem,
    amount: u64,
) -> Result<(BalanceCiphertext, HiddenAmountWitness), RegevAdapterError> {
    let message = encode_value_message(amount, system.params.n);
    let (ciphertext, encryption) = encrypt(rng, &system.params, &system.pk, &message);
    Ok((
        ciphertext_to_plain(&ciphertext),
        HiddenAmountWitness { amount, encryption },
    ))
}

fn checked_witness(
    system: &PreparedChannelSystem,
    plain: &BalanceCiphertext,
    witness: &HiddenAmountWitness,
) -> Result<(Ciphertext, EncryptionWitness), RegevAdapterError> {
    if witness.encryption.m != encode_value_message(witness.amount, system.params.n) {
        return Err(RegevAdapterError::CiphertextMismatch);
    }
    Ok((
        plain_to_ciphertext(system, plain)?,
        witness.encryption.clone(),
    ))
}

/// Prove `before = after + delta` (as n-bit integers) together with the
/// well-formedness of all three ciphertexts, in one STARK instance.
pub fn prove_transfer(
    system: &PreparedChannelSystem,
    before: (&BalanceCiphertext, &HiddenAmountWitness),
    delta: (&BalanceCiphertext, &HiddenAmountWitness),
    after: (&BalanceCiphertext, &HiddenAmountWitness),
) -> Result<Vec<u8>, RegevAdapterError> {
    if after
        .1
        .amount
        .checked_add(delta.1.amount)
        .is_none_or(|sum| sum != before.1.amount)
    {
        return Err(RegevAdapterError::ConservationMismatch);
    }
    let (before_ct, before_witness) = checked_witness(system, before.0, before.1)?;
    let (delta_ct, delta_witness) = checked_witness(system, delta.0, delta.1)?;
    let (after_ct, after_witness) = checked_witness(system, after.0, after.1)?;

    let transfer = Transfer {
        before: before_ct,
        delta: delta_ct,
        after: after_ct,
    };
    let witness = TransferWitness {
        before: before_witness,
        delta: delta_witness,
        after: after_witness,
    };
    let proof = prove_transfers(
        &system.config,
        &system.params,
        &system.pk,
        &[transfer],
        &[witness],
    );
    postcard::to_allocvec(&proof).map_err(|_| RegevAdapterError::ProofSerialization)
}

/// Verify a transfer proof against the claimed `(before, delta, after)`
/// ciphertext triple.
pub fn verify_transfer_proof(
    system: &PreparedChannelSystem,
    before: &BalanceCiphertext,
    delta: &BalanceCiphertext,
    after: &BalanceCiphertext,
    proof_bytes: &[u8],
) -> Result<(), RegevAdapterError> {
    let proof: RegevProof =
        postcard::from_bytes(proof_bytes).map_err(|_| RegevAdapterError::ProofDeserialization)?;
    let transfer = Transfer {
        before: plain_to_ciphertext(system, before)?,
        delta: plain_to_ciphertext(system, delta)?,
        after: plain_to_ciphertext(system, after)?,
    };
    verify_transfers(
        &system.config,
        &system.params,
        &system.pk,
        &[transfer],
        &proof,
    )
    .map_err(|error| RegevAdapterError::ProofVerification(error.to_string()))
}

/// Deterministically recompute `c1 = a·r + e1`, `c2 = b·r + e2 + Δ·m` in
/// `Z_q[x]/(x^n + 1)` from explicit randomness, returning the ciphertext and
/// the quotient polynomials `k1, k2` of the reduction mod `x^n + 1`.
fn reencrypt(
    system: &PreparedChannelSystem,
    message: &[u8],
    r: &[i8],
    e1: (&[u8], &[u8]),
    e2: (&[u8], &[u8]),
) -> Result<(Ciphertext, Vec<F>, Vec<F>), RegevAdapterError> {
    let n = system.params.n;
    if r.len() != n || e1.0.len() != n || e1.1.len() != n || e2.0.len() != n || e2.1.len() != n {
        return Err(RegevAdapterError::WitnessShareShapeMismatch);
    }
    if r.iter().any(|&x| !(-1..=1).contains(&x))
        || e1
            .0
            .iter()
            .chain(e1.1)
            .chain(e2.0)
            .chain(e2.1)
            .any(|&x| x > 2)
    {
        return Err(RegevAdapterError::WitnessShareOutOfRange);
    }

    let r_f: Vec<F> = r.iter().map(|&x| centered_to_field(x as i64)).collect();
    let noise = |halves: (&[u8], &[u8])| -> Vec<F> {
        halves
            .0
            .iter()
            .zip(halves.1)
            .map(|(&u, &v)| centered_to_field(u as i64 - v as i64))
            .collect()
    };
    // prod = lo + (x^n + 1)·hi.
    let negacyclic_mul = |a: &[F]| -> (Vec<F>, Vec<F>) {
        let prod = full_poly_mul(a, &r_f);
        let lo = (0..n).map(|i| prod[i] - prod[n + i]).collect();
        let hi = (n..2 * n).map(|i| prod[i]).collect();
        (lo, hi)
    };
    let delta_scale = F::from_u32(system.params.delta());

    let (ar_lo, k1) = negacyclic_mul(&system.pk.a);
    let c1: Vec<F> = ar_lo
        .into_iter()
        .zip(noise(e1))
        .map(|(x, e)| x + e)
        .collect();
    let (br_lo, k2) = negacyclic_mul(&system.pk.b);
    let c2: Vec<F> = br_lo
        .into_iter()
        .zip(noise(e2))
        .zip(message)
        .map(|((x, e), &m)| x + e + delta_scale * F::from_u8(m))
        .collect();
    Ok((Ciphertext { c1, c2 }, k1, k2))
}

/// Check that a privately held witness opens the published ciphertext.
pub fn verify_witness_matches_ciphertext(
    system: &PreparedChannelSystem,
    witness: &HiddenAmountWitness,
    expected: &BalanceCiphertext,
) -> Result<(), RegevAdapterError> {
    let message = encode_value_message(witness.amount, system.params.n);
    if witness.encryption.m != message {
        return Err(RegevAdapterError::CiphertextMismatch);
    }
    let (recomputed, _, _) = reencrypt(
        system,
        &message,
        &witness.encryption.r,
        (&witness.encryption.e1u, &witness.encryption.e1v),
        (&witness.encryption.e2u, &witness.encryption.e2v),
    )?;
    if ciphertext_to_plain(&recomputed) != *expected {
        return Err(RegevAdapterError::CiphertextMismatch);
    }
    Ok(())
}

/// Rebuild the amount ciphertext and its full encryption witness from a
/// receiver witness share. The receiver compares the ciphertext against the
/// published one and then uses the witness in its own transfer proof.
pub fn witness_share_to_witness(
    system: &PreparedChannelSystem,
    share: &ReceiverWitnessShare,
) -> Result<(BalanceCiphertext, HiddenAmountWitness), RegevAdapterError> {
    let message = encode_value_message(share.delta, system.params.n);
    let (recomputed, k1, k2) = reencrypt(
        system,
        &message,
        &share.r,
        (&share.e1u, &share.e1v),
        (&share.e2u, &share.e2v),
    )?;
    Ok((
        ciphertext_to_plain(&recomputed),
        HiddenAmountWitness {
            amount: share.delta,
            encryption: EncryptionWitness {
                r: share.r.clone(),
                e1u: share.e1u.clone(),
                e1v: share.e1v.clone(),
                e2u: share.e2u.clone(),
                e2v: share.e2v.clone(),
                m: message,
                k1,
                k2,
            },
        },
    ))
}

/// Sender-side balance update: `before - delta`, rejecting overdrafts.
pub fn apply_amount_to_sender_balance(
    balance_before: u64,
    delta: u64,
) -> Result<u64, RegevAdapterError> {
    balance_before
        .checked_sub(delta)
        .ok_or(RegevAdapterError::AmountUnderflow)
}

/// Receiver-side balance update: `before + delta`.
pub fn apply_amount_to_receiver_balance(
    balance_before: u64,
    delta: u64,
) -> Result<u64, RegevAdapterError> {
    balance_before
        .checked_add(delta)
        .ok_or(RegevAdapterError::AmountOverflow)
}

/// Audit-only decryption with the channel decryption key.
pub fn decrypt_amount(
    system: &PreparedChannelSystem,
    key: &ChannelDecryptionKey,
    ciphertext: &BalanceCiphertext,
) -> Result<u128, RegevAdapterError> {
    if key.s.len() != system.params.n {
        return Err(RegevAdapterError::KeyShapeMismatch);
    }
    let ciphertext = plain_to_ciphertext(system, ciphertext)?;
    Ok(decrypt_value(
        &system.params,
        &SecretKey { s: key.s.clone() },
        &ciphertext,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::SmallRng;

    const RING_DIMENSION: usize = 128;

    fn system_and_keys() -> (PreparedChannelSystem, ChannelDecryptionKey, SmallRng) {
        let mut rng = SmallRng::seed_from_u64(42);
        let (encryption_key, decryption_key) =
            generate_channel_encryption_key(&mut rng, RING_DIMENSION).expect("keygen");
        let system = prepare_channel_system(&encryption_key, SecurityLevel::Test).expect("prepare");
        (system, decryption_key, rng)
    }

    #[test]
    fn encrypt_witness_and_audit_decrypt_roundtrip() {
        let (system, decryption_key, mut rng) = system_and_keys();
        let (ciphertext, witness) = encrypt_amount(&mut rng, &system, 31_337).expect("encrypt");

        verify_witness_matches_ciphertext(&system, &witness, &ciphertext)
            .expect("witness should open ciphertext");
        assert_eq!(
            decrypt_amount(&system, &decryption_key, &ciphertext).expect("decrypt"),
            31_337
        );
    }

    #[test]
    fn transfer_proof_roundtrip_verifies() {
        let (system, _, mut rng) = system_and_keys();
        let (before_ct, before_w) = encrypt_amount(&mut rng, &system, 500).expect("encrypt");
        let (delta_ct, delta_w) = encrypt_amount(&mut rng, &system, 25).expect("encrypt");
        let (after_ct, after_w) = encrypt_amount(&mut rng, &system, 475).expect("encrypt");

        let proof = prove_transfer(
            &system,
            (&before_ct, &before_w),
            (&delta_ct, &delta_w),
            (&after_ct, &after_w),
        )
        .expect("prove");
        verify_transfer_proof(&system, &before_ct, &delta_ct, &after_ct, &proof).expect("verify");
    }

    #[test]
    fn transfer_proof_is_bound_to_the_statement() {
        let (system, _, mut rng) = system_and_keys();
        let (before_ct, before_w) = encrypt_amount(&mut rng, &system, 500).expect("encrypt");
        let (delta_ct, delta_w) = encrypt_amount(&mut rng, &system, 25).expect("encrypt");
        let (after_ct, after_w) = encrypt_amount(&mut rng, &system, 475).expect("encrypt");
        let proof = prove_transfer(
            &system,
            (&before_ct, &before_w),
            (&delta_ct, &delta_w),
            (&after_ct, &after_w),
        )
        .expect("prove");

        // Swapped roles claim a different amount was moved.
        assert!(verify_transfer_proof(&system, &before_ct, &after_ct, &delta_ct, &proof).is_err());

        // A different `before` ciphertext (e.g. not the signed leaf).
        let (other_ct, _) = encrypt_amount(&mut rng, &system, 500).expect("encrypt");
        assert!(verify_transfer_proof(&system, &other_ct, &delta_ct, &after_ct, &proof).is_err());

        let mut tampered = proof.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(
            verify_transfer_proof(&system, &before_ct, &delta_ct, &after_ct, &tampered).is_err()
        );
    }

    #[test]
    fn non_conserving_transfer_is_rejected_before_proving() {
        let (system, _, mut rng) = system_and_keys();
        let (before_ct, before_w) = encrypt_amount(&mut rng, &system, 500).expect("encrypt");
        let (delta_ct, delta_w) = encrypt_amount(&mut rng, &system, 25).expect("encrypt");
        let (after_ct, after_w) = encrypt_amount(&mut rng, &system, 480).expect("encrypt");

        assert!(matches!(
            prove_transfer(
                &system,
                (&before_ct, &before_w),
                (&delta_ct, &delta_w),
                (&after_ct, &after_w),
            ),
            Err(RegevAdapterError::ConservationMismatch)
        ));
    }

    #[test]
    fn witness_share_rebuilds_the_amount_ciphertext_and_witness() {
        let (system, _, mut rng) = system_and_keys();
        let (ciphertext, witness) = encrypt_amount(&mut rng, &system, 25).expect("encrypt");

        let share = ReceiverWitnessShare {
            channel_id: [0; 32],
            next_version: 1,
            sender_index: 0,
            receiver_index: 1,
            delta: 25,
            r: witness.encryption.r.clone(),
            e1u: witness.encryption.e1u.clone(),
            e1v: witness.encryption.e1v.clone(),
            e2u: witness.encryption.e2u.clone(),
            e2v: witness.encryption.e2v.clone(),
        };
        let (rebuilt_ct, rebuilt_witness) =
            witness_share_to_witness(&system, &share).expect("rebuild");

        assert_eq!(rebuilt_ct, ciphertext);
        assert_eq!(rebuilt_witness.encryption.k1, witness.encryption.k1);
        assert_eq!(rebuilt_witness.encryption.k2, witness.encryption.k2);

        let mut wrong_delta = share.clone();
        wrong_delta.delta = 26;
        let (mismatched_ct, _) =
            witness_share_to_witness(&system, &wrong_delta).expect("rebuild with wrong delta");
        assert_ne!(mismatched_ct, ciphertext);
    }

    #[test]
    fn witness_mismatch_is_detected() {
        let (system, _, mut rng) = system_and_keys();
        let (ciphertext, witness) = encrypt_amount(&mut rng, &system, 100).expect("encrypt");
        let (other_ciphertext, _) = encrypt_amount(&mut rng, &system, 100).expect("encrypt");

        assert!(verify_witness_matches_ciphertext(&system, &witness, &other_ciphertext).is_err());

        let mut wrong_amount = witness.clone();
        wrong_amount.amount = 101;
        assert!(verify_witness_matches_ciphertext(&system, &wrong_amount, &ciphertext).is_err());
    }

    #[test]
    fn balance_arithmetic_is_checked() {
        assert_eq!(apply_amount_to_sender_balance(500, 120).expect("sub"), 380);
        assert!(matches!(
            apply_amount_to_sender_balance(10, 20),
            Err(RegevAdapterError::AmountUnderflow)
        ));
        assert_eq!(apply_amount_to_receiver_balance(100, 25).expect("add"), 125);
        assert!(matches!(
            apply_amount_to_receiver_balance(u64::MAX, 1),
            Err(RegevAdapterError::AmountOverflow)
        ));
    }

    #[test]
    fn full_u64_amounts_are_supported() {
        let (system, decryption_key, mut rng) = system_and_keys();
        let (ciphertext, witness) = encrypt_amount(&mut rng, &system, u64::MAX).expect("encrypt");
        verify_witness_matches_ciphertext(&system, &witness, &ciphertext).expect("open");
        assert_eq!(
            decrypt_amount(&system, &decryption_key, &ciphertext).expect("decrypt"),
            u64::MAX as u128
        );
    }

    #[test]
    fn ring_dimension_below_64_is_rejected() {
        let mut rng = SmallRng::seed_from_u64(1);
        assert!(matches!(
            generate_channel_encryption_key(&mut rng, 32),
            Err(RegevAdapterError::KeyShapeMismatch)
        ));
    }
}
