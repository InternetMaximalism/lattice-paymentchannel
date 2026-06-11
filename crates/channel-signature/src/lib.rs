use std::collections::BTreeSet;

use channel_types::{
    ChannelParams, Hash32, OffchainState, ParticipantSignature, SignedState, SigningPublicKey,
    state_signing_hash,
};
use sphincsplus_adapter::{
    PublicKey, SecretKey, Signature, SphincsPlusError, sign_detached, verify_detached,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ChannelSignatureError {
    #[error(transparent)]
    SphincsPlus(#[from] SphincsPlusError),
    #[error("channel id mismatch between params and state")]
    ChannelIdMismatch,
    #[error("state channel id mismatch")]
    StateChannelIdMismatch,
    #[error("participant not found: {0}")]
    ParticipantNotFound(u16),
    #[error("missing signature for participant {0}")]
    MissingSignature(u16),
    #[error("duplicate signature for participant {0}")]
    DuplicateSignature(u16),
}

fn public_key_from_bytes(bytes: &SigningPublicKey) -> Result<PublicKey, ChannelSignatureError> {
    Ok(PublicKey::from_slice(bytes)?)
}

fn state_message(state: &OffchainState) -> Hash32 {
    state_signing_hash(state)
}

pub fn sign_state(
    participant_index: u16,
    secret_key: &SecretKey,
    state: &OffchainState,
) -> Result<ParticipantSignature, ChannelSignatureError> {
    let signature = sign_detached(secret_key, &state_message(state))?;
    Ok(ParticipantSignature {
        participant_index,
        signature: signature.0.to_vec(),
    })
}

pub fn verify_participant_signature(
    params: &ChannelParams,
    state: &OffchainState,
    signature: &ParticipantSignature,
) -> Result<(), ChannelSignatureError> {
    if params.channel_id != state.channel_id {
        return Err(ChannelSignatureError::ChannelIdMismatch);
    }

    let participant = params
        .participants
        .iter()
        .find(|participant| participant.index == signature.participant_index)
        .ok_or(ChannelSignatureError::ParticipantNotFound(
            signature.participant_index,
        ))?;

    let public_key = public_key_from_bytes(&participant.signing_key)?;
    let signature = Signature::from_slice(&signature.signature)?;
    verify_detached(&public_key, &state_message(state), &signature)?;
    Ok(())
}

pub fn verify_signed_state(
    params: &ChannelParams,
    signed_state: &SignedState,
) -> Result<(), ChannelSignatureError> {
    if params.channel_id != signed_state.state.channel_id {
        return Err(ChannelSignatureError::ChannelIdMismatch);
    }

    let mut seen = BTreeSet::new();
    for signature in &signed_state.signatures {
        if !seen.insert(signature.participant_index) {
            return Err(ChannelSignatureError::DuplicateSignature(
                signature.participant_index,
            ));
        }
        verify_participant_signature(params, &signed_state.state, signature)?;
    }

    for participant in &params.participants {
        if !seen.contains(&participant.index) {
            return Err(ChannelSignatureError::MissingSignature(participant.index));
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use channel_types::{
        Address20, BalanceCiphertext, ChannelParams, Participant, ParticipantLeaf, SignedState,
        empty_hash, state_with_computed_root,
    };
    use sphincsplus_adapter::{SEED_BYTES, generate_keypair_from_seed};

    use super::*;

    fn hash32(byte: u8) -> Hash32 {
        [byte; 32]
    }

    fn zero_ciphertext() -> BalanceCiphertext {
        BalanceCiphertext {
            c1: vec![0; 8],
            c2: vec![0; 8],
        }
    }

    fn address20(byte: u8) -> Address20 {
        [byte; 20]
    }

    fn seeded_keypair(byte: u8) -> sphincsplus_adapter::Keypair {
        let seed = [byte; SEED_BYTES];
        generate_keypair_from_seed(&seed).expect("seeded keypair")
    }

    fn participant(index: u16, signing_key: SigningPublicKey) -> Participant {
        Participant {
            index,
            signing_key,
            withdraw_key: address20(index as u8),
        }
    }

    fn state(channel_id: Hash32) -> OffchainState {
        state_with_computed_root(
            channel_id,
            1,
            empty_hash(),
            vec![
                ParticipantLeaf {
                    channel_id,
                    state_version: 1,
                    participant_index: 0,
                    withdraw_key: address20(0),
                    balance_ciphertext: zero_ciphertext(),
                },
                ParticipantLeaf {
                    channel_id,
                    state_version: 1,
                    participant_index: 1,
                    withdraw_key: address20(1),
                    balance_ciphertext: zero_ciphertext(),
                },
            ],
            hash32(7),
        )
    }

    #[test]
    fn verify_signed_state_roundtrip() {
        let channel_id = hash32(9);
        let kp0 = seeded_keypair(10);
        let kp1 = seeded_keypair(11);
        let params = ChannelParams {
            channel_id,
            asset_id: hash32(2),
            participant_count: 2,
            participants: vec![
                participant(0, *kp0.public_key.as_bytes()),
                participant(1, *kp1.public_key.as_bytes()),
            ],
            challenge_period: 86_400,
            settlement_contract: address20(3),
            total_balance_verifier: address20(4),
            proof_system_id: hash32(5),
        };
        let state = state(channel_id);
        let signed_state = SignedState {
            state: state.clone(),
            signatures: vec![
                sign_state(0, &kp0.secret_key, &state).expect("signer 0"),
                sign_state(1, &kp1.secret_key, &state).expect("signer 1"),
            ],
        };

        verify_signed_state(&params, &signed_state).expect("signed state should verify");
    }

    #[test]
    fn tampered_signature_fails() {
        let channel_id = hash32(9);
        let kp0 = seeded_keypair(10);
        let kp1 = seeded_keypair(11);
        let params = ChannelParams {
            channel_id,
            asset_id: hash32(2),
            participant_count: 2,
            participants: vec![
                participant(0, *kp0.public_key.as_bytes()),
                participant(1, *kp1.public_key.as_bytes()),
            ],
            challenge_period: 86_400,
            settlement_contract: address20(3),
            total_balance_verifier: address20(4),
            proof_system_id: hash32(5),
        };
        let offchain_state = state(channel_id);
        let mut bad_signature = sign_state(0, &kp0.secret_key, &offchain_state).expect("signer 0");
        bad_signature.signature[0] ^= 1;
        let signed_state = SignedState {
            state: offchain_state.clone(),
            signatures: vec![
                bad_signature,
                sign_state(1, &kp1.secret_key, &offchain_state).expect("signer 1"),
            ],
        };

        let error =
            verify_signed_state(&params, &signed_state).expect_err("verification should fail");
        assert!(matches!(
            error,
            ChannelSignatureError::SphincsPlus(SphincsPlusError::VerificationFailed)
        ));
    }
}
