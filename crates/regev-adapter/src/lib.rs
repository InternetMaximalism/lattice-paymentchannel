//! Wraps `regev_plonky3` behind a channel-focused API.
//!
//! Every hidden balance and transfer amount in the channel is a Regev
//! (Ring-LWE) ciphertext under the channel-wide encryption key. The value is
//! bit-decomposed into the low `value_bits` message coefficients, and every
//! published ciphertext carries a STARK proof of correct encryption bundled
//! with a range proof that the encoded value lies in `[0, bound)`.
//!
//! Unlike the SIS commitment scheme this replaces, the bit-encoded
//! ciphertexts are not homomorphic at the value level, so balance updates
//! re-encrypt the new balance instead of adding commitments. Arithmetic
//! consistency (`after = before ± delta`) is checked by the two parties that
//! know the openings; everyone else checks well-formedness and range.

use channel_types::{BalanceCiphertext, ChannelEncryptionKey, ReceiverWitnessShare};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use rand::Rng;
use regev_plonky3::ntt::full_poly_mul;
use regev_plonky3::regev::{F, centered_to_field};
use regev_plonky3::{
    Ciphertext, EncryptionWitness, PublicKey, RangeSpec, RegevParams, RegevProof, RegevStarkConfig,
    SecretKey, decrypt, default_config, encrypt, keygen, prove_encryptions_with_range, test_config,
    verify_encryptions_with_range,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RegevAdapterError {
    #[error("amount underflow")]
    AmountUnderflow,
    #[error("amount {amount} outside [0, {bound})")]
    AmountOutOfRange { amount: u64, bound: u64 },
    #[error("witness does not match expected ciphertext")]
    CiphertextMismatch,
    #[error("ciphertext shape does not match the ring dimension")]
    CiphertextShapeMismatch,
    #[error("coefficient is not a canonical field element")]
    NonCanonicalCoefficient,
    #[error("encryption key shape is invalid")]
    KeyShapeMismatch,
    #[error("witness share randomness shape is invalid")]
    WitnessShareShapeMismatch,
    #[error("witness share randomness is out of range")]
    WitnessShareOutOfRange,
    #[error(
        "invalid range configuration: value_bits must be in 1..={max_bits} and bound in 1..=2^value_bits"
    )]
    InvalidRangeConfig { max_bits: usize },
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
/// the full encryption witness. Held privately by the value's owner.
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
    range: RangeSpec,
    config: RegevStarkConfig,
    pk: PublicKey,
}

impl PreparedChannelSystem {
    pub fn ring_dimension(&self) -> usize {
        self.params.n
    }

    pub fn value_bits(&self) -> usize {
        self.range.value_bits
    }

    /// Exclusive upper bound proven for every balance and transfer amount.
    pub fn bound(&self) -> u64 {
        self.range.bound
    }
}

/// Generate the channel-wide encryption key. The decryption key is not
/// needed to run the channel; discard it or hand it to an auditor.
pub fn generate_channel_encryption_key<R: Rng>(
    rng: &mut R,
    ring_dimension: usize,
) -> Result<(ChannelEncryptionKey, ChannelDecryptionKey), RegevAdapterError> {
    if !ring_dimension.is_power_of_two() || ring_dimension < 2 {
        return Err(RegevAdapterError::KeyShapeMismatch);
    }
    let params = RegevParams {
        n: ring_dimension,
        eta: 2,
    };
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
    value_bits: usize,
    bound: u64,
    security: SecurityLevel,
) -> Result<PreparedChannelSystem, RegevAdapterError> {
    let n = key.a.len();
    if !n.is_power_of_two() || n < 2 || key.b.len() != n || value_bits > n {
        return Err(RegevAdapterError::KeyShapeMismatch);
    }
    if !(1..=RangeSpec::MAX_VALUE_BITS).contains(&value_bits)
        || bound < 1
        || bound > (1u64 << value_bits)
    {
        return Err(RegevAdapterError::InvalidRangeConfig {
            max_bits: RangeSpec::MAX_VALUE_BITS,
        });
    }
    Ok(PreparedChannelSystem {
        params: RegevParams { n, eta: 2 },
        range: RangeSpec { value_bits, bound },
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

/// Bit-decompose `amount` into the low `value_bits` message coefficients.
fn amount_to_message(
    system: &PreparedChannelSystem,
    amount: u64,
) -> Result<Vec<u8>, RegevAdapterError> {
    if amount >= system.range.bound {
        return Err(RegevAdapterError::AmountOutOfRange {
            amount,
            bound: system.range.bound,
        });
    }
    let mut message = vec![0u8; system.params.n];
    for (i, bit) in message.iter_mut().take(system.range.value_bits).enumerate() {
        *bit = ((amount >> i) & 1) as u8;
    }
    Ok(message)
}

fn message_to_amount(system: &PreparedChannelSystem, message: &[u8]) -> u64 {
    message
        .iter()
        .take(system.range.value_bits)
        .enumerate()
        .map(|(i, &bit)| (bit as u64) << i)
        .sum()
}

/// Encrypt `amount` under the channel key. The caller keeps the returned
/// witness private; the ciphertext is what goes into the state.
pub fn encrypt_amount<R: Rng>(
    rng: &mut R,
    system: &PreparedChannelSystem,
    amount: u64,
) -> Result<(BalanceCiphertext, HiddenAmountWitness), RegevAdapterError> {
    let message = amount_to_message(system, amount)?;
    let (ciphertext, encryption) = encrypt(rng, &system.params, &system.pk, &message);
    Ok((
        ciphertext_to_plain(&ciphertext),
        HiddenAmountWitness { amount, encryption },
    ))
}

/// Prove that every ciphertext is a well-formed encryption of a value in
/// `[0, bound)`. All pairs are batched into a single proof.
pub fn prove_amounts(
    system: &PreparedChannelSystem,
    items: &[(&BalanceCiphertext, &HiddenAmountWitness)],
) -> Result<Vec<u8>, RegevAdapterError> {
    let mut ciphertexts = Vec::with_capacity(items.len());
    let mut witnesses = Vec::with_capacity(items.len());
    for (plain, witness) in items {
        let expected_message = amount_to_message(system, witness.amount)?;
        if witness.encryption.m != expected_message {
            return Err(RegevAdapterError::CiphertextMismatch);
        }
        ciphertexts.push(plain_to_ciphertext(system, plain)?);
        witnesses.push(witness.encryption.clone());
    }
    let proof = prove_encryptions_with_range(
        &system.config,
        &system.params,
        &system.pk,
        &ciphertexts,
        &witnesses,
        system.range,
    );
    postcard::to_allocvec(&proof).map_err(|_| RegevAdapterError::ProofSerialization)
}

/// Verify a batched encryption-plus-range proof against the ciphertexts, in
/// the same order they were proven.
pub fn verify_amounts_proof(
    system: &PreparedChannelSystem,
    ciphertexts: &[&BalanceCiphertext],
    proof_bytes: &[u8],
) -> Result<(), RegevAdapterError> {
    let proof: RegevProof =
        postcard::from_bytes(proof_bytes).map_err(|_| RegevAdapterError::ProofDeserialization)?;
    let ciphertexts: Vec<Ciphertext> = ciphertexts
        .iter()
        .map(|plain| plain_to_ciphertext(system, plain))
        .collect::<Result<_, _>>()?;
    verify_encryptions_with_range(
        &system.config,
        &system.params,
        &system.pk,
        &ciphertexts,
        &proof,
        system.range,
    )
    .map_err(|error| RegevAdapterError::ProofVerification(error.to_string()))
}

/// Deterministically recompute `c1 = a·r + e1`, `c2 = b·r + e2 + Δ·m`
/// in `Z_q[x]/(x^n + 1)` from explicit randomness.
fn reencrypt(
    system: &PreparedChannelSystem,
    message: &[u8],
    r: &[i8],
    e1: (&[u8], &[u8]),
    e2: (&[u8], &[u8]),
) -> Result<Ciphertext, RegevAdapterError> {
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
    // prod = lo + (x^n + 1)·hi; only the negacyclic remainder is needed.
    let negacyclic_mul = |a: &[F]| -> Vec<F> {
        let prod = full_poly_mul(a, &r_f);
        (0..n).map(|i| prod[i] - prod[n + i]).collect()
    };
    let delta = F::from_u32(RegevParams::delta());

    let c1: Vec<F> = negacyclic_mul(&system.pk.a)
        .into_iter()
        .zip(noise(e1))
        .map(|(x, e)| x + e)
        .collect();
    let c2: Vec<F> = negacyclic_mul(&system.pk.b)
        .into_iter()
        .zip(noise(e2))
        .zip(message)
        .map(|((x, e), &m)| x + e + delta * F::from_u8(m))
        .collect();
    Ok(Ciphertext { c1, c2 })
}

/// Check that a privately held witness opens the published ciphertext.
pub fn verify_witness_matches_ciphertext(
    system: &PreparedChannelSystem,
    witness: &HiddenAmountWitness,
    expected: &BalanceCiphertext,
) -> Result<(), RegevAdapterError> {
    let message = amount_to_message(system, witness.amount)?;
    if witness.encryption.m != message {
        return Err(RegevAdapterError::CiphertextMismatch);
    }
    let recomputed = reencrypt(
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

/// Recompute the amount ciphertext a receiver witness share claims to open.
/// The receiver compares this against the published amount ciphertext.
pub fn witness_share_ciphertext(
    system: &PreparedChannelSystem,
    share: &ReceiverWitnessShare,
) -> Result<BalanceCiphertext, RegevAdapterError> {
    let message = amount_to_message(system, share.delta)?;
    let recomputed = reencrypt(
        system,
        &message,
        &share.r,
        (&share.e1u, &share.e1v),
        (&share.e2u, &share.e2v),
    )?;
    Ok(ciphertext_to_plain(&recomputed))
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

/// Receiver-side balance update: `before + delta`, rejecting results the
/// range proof could not cover.
pub fn apply_amount_to_receiver_balance(
    system: &PreparedChannelSystem,
    balance_before: u64,
    delta: u64,
) -> Result<u64, RegevAdapterError> {
    balance_before
        .checked_add(delta)
        .filter(|&amount| amount < system.range.bound)
        .ok_or(RegevAdapterError::AmountOutOfRange {
            amount: balance_before.saturating_add(delta),
            bound: system.range.bound,
        })
}

/// Audit-only decryption with the channel decryption key.
pub fn decrypt_amount(
    system: &PreparedChannelSystem,
    key: &ChannelDecryptionKey,
    ciphertext: &BalanceCiphertext,
) -> Result<u64, RegevAdapterError> {
    if key.s.len() != system.params.n {
        return Err(RegevAdapterError::KeyShapeMismatch);
    }
    let ciphertext = plain_to_ciphertext(system, ciphertext)?;
    let message = decrypt(&system.params, &SecretKey { s: key.s.clone() }, &ciphertext);
    Ok(message_to_amount(system, &message))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::SmallRng;

    const RING_DIMENSION: usize = 128;
    const VALUE_BITS: usize = 16;
    const BOUND: u64 = 50_000;

    fn system_and_keys() -> (PreparedChannelSystem, ChannelDecryptionKey, SmallRng) {
        let mut rng = SmallRng::seed_from_u64(42);
        let (encryption_key, decryption_key) =
            generate_channel_encryption_key(&mut rng, RING_DIMENSION).expect("keygen");
        let system =
            prepare_channel_system(&encryption_key, VALUE_BITS, BOUND, SecurityLevel::Test)
                .expect("prepare");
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
    fn batched_proof_roundtrip_verifies() {
        let (system, _, mut rng) = system_and_keys();
        let (amount_ct, amount_witness) = encrypt_amount(&mut rng, &system, 25).expect("encrypt");
        let (balance_ct, balance_witness) =
            encrypt_amount(&mut rng, &system, 475).expect("encrypt");

        let proof = prove_amounts(
            &system,
            &[
                (&amount_ct, &amount_witness),
                (&balance_ct, &balance_witness),
            ],
        )
        .expect("prove");
        verify_amounts_proof(&system, &[&amount_ct, &balance_ct], &proof).expect("verify");
    }

    #[test]
    fn proof_bound_to_ciphertext_order_and_contents() {
        let (system, _, mut rng) = system_and_keys();
        let (amount_ct, amount_witness) = encrypt_amount(&mut rng, &system, 25).expect("encrypt");
        let (balance_ct, balance_witness) =
            encrypt_amount(&mut rng, &system, 475).expect("encrypt");
        let proof = prove_amounts(
            &system,
            &[
                (&amount_ct, &amount_witness),
                (&balance_ct, &balance_witness),
            ],
        )
        .expect("prove");

        assert!(verify_amounts_proof(&system, &[&balance_ct, &amount_ct], &proof).is_err());

        let mut tampered = amount_ct.clone();
        tampered.c2[0] ^= 1;
        assert!(verify_amounts_proof(&system, &[&tampered, &balance_ct], &proof).is_err());

        let mut tampered_proof = proof.clone();
        let last = tampered_proof.len() - 1;
        tampered_proof[last] ^= 0x01;
        assert!(
            verify_amounts_proof(&system, &[&amount_ct, &balance_ct], &tampered_proof).is_err()
        );
    }

    #[test]
    fn amount_must_stay_below_bound() {
        let (system, _, mut rng) = system_and_keys();
        assert!(matches!(
            encrypt_amount(&mut rng, &system, BOUND),
            Err(RegevAdapterError::AmountOutOfRange { .. })
        ));
        assert!(encrypt_amount(&mut rng, &system, BOUND - 1).is_ok());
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
        let (system, _, _) = system_and_keys();
        assert_eq!(apply_amount_to_sender_balance(500, 120).expect("sub"), 380);
        assert!(matches!(
            apply_amount_to_sender_balance(10, 20),
            Err(RegevAdapterError::AmountUnderflow)
        ));
        assert_eq!(
            apply_amount_to_receiver_balance(&system, 100, 25).expect("add"),
            125
        );
        assert!(matches!(
            apply_amount_to_receiver_balance(&system, BOUND - 1, 1),
            Err(RegevAdapterError::AmountOutOfRange { .. })
        ));
    }

    #[test]
    fn range_config_is_validated() {
        let mut rng = SmallRng::seed_from_u64(1);
        let (key, _) = generate_channel_encryption_key(&mut rng, RING_DIMENSION).expect("keygen");
        assert!(prepare_channel_system(&key, 0, 1, SecurityLevel::Test).is_err());
        assert!(prepare_channel_system(&key, 30, 1, SecurityLevel::Test).is_err());
        assert!(prepare_channel_system(&key, 16, 0, SecurityLevel::Test).is_err());
        assert!(prepare_channel_system(&key, 16, (1 << 16) + 1, SecurityLevel::Test).is_err());
        assert!(prepare_channel_system(&key, 16, 1 << 16, SecurityLevel::Test).is_ok());
    }
}
