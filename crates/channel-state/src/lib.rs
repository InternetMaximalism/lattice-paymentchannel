//! Off-chain state transitions for Regev-encrypted balances.
//!
//! A payment is a two-phase exchange producing two transfer proofs that any
//! third party can check against the previous signed state:
//!
//! 1. **Propose (sender).** The sender encrypts the amount and their own
//!    post-transfer balance, then proves the triple
//!    `(prev sender leaf, amount, new sender leaf)` with one transfer STARK:
//!    all three are well-formed encryptions and
//!    `before = after + delta` as n-bit integers (no underflow possible).
//!    The receiver additionally gets a witness share opening the amount
//!    ciphertext.
//! 2. **Accept (receiver).** The receiver rebuilds the amount ciphertext
//!    from the share (confirming `delta`), encrypts their own new balance,
//!    and proves the triple `(new receiver leaf, amount, prev receiver
//!    leaf)` — i.e. `new = old + delta` — completing the update bundle.
//!
//! [`verify_update_bundle`] then gives **third-party conservation**: both
//! proofs bind to the previous state's leaves and to one shared amount
//! ciphertext, so the sender lost exactly what the receiver gained, no leaf
//! went negative, and every other leaf is unchanged. No range proofs or
//! balance caps are needed; the ripple-carry constraint is exact over the
//! integers.

use channel_types::{
    OffchainState, ParticipantLeaf, ReceiverWitnessShare, TransferProposal, UpdateProposalBundle,
    state_signing_hash, state_with_computed_root, transition_meta_hash,
};
use rand::Rng;
use regev_adapter::{
    HiddenAmountWitness, PreparedChannelSystem, RegevAdapterError,
    apply_amount_to_receiver_balance, apply_amount_to_sender_balance, encrypt_amount,
    prove_transfer, verify_transfer_proof, verify_witness_matches_ciphertext,
    witness_share_to_witness,
};
use thiserror::Error;

pub const PROOF_FORMAT_VERSION: u32 = 4;

#[derive(Debug, Error)]
pub enum ChannelStateError {
    #[error(transparent)]
    Proof(#[from] RegevAdapterError),
    #[error("invalid participant indices")]
    InvalidParticipantIndices,
    #[error("participant not found: {0}")]
    ParticipantNotFound(u16),
    #[error("channel id mismatch")]
    ChannelIdMismatch,
    #[error("next version mismatch")]
    NextVersionMismatch,
    #[error("previous state hash mismatch")]
    PrevStateHashMismatch,
    #[error("participant count mismatch")]
    ParticipantCountMismatch,
    #[error("unsupported proof format version {0}")]
    UnsupportedProofFormat(u32),
    #[error("participant metadata changed unexpectedly for index {0}")]
    UnexpectedParticipantMetadata(u16),
    #[error("unchanged participant ciphertext changed for index {0}")]
    UnexpectedUnchangedCiphertext(u16),
    #[error("sender transfer proof rejected")]
    SenderProofRejected,
    #[error("receiver transfer proof rejected")]
    ReceiverProofRejected,
    #[error("receiver witness share mismatch")]
    ReceiverWitnessShareMismatch,
}

/// Everything the sender produces in phase one.
#[derive(Clone, Debug)]
pub struct SenderTransferArtifacts {
    pub proposal: TransferProposal,
    pub receiver_share: ReceiverWitnessShare,
    /// The opening of the sender's new balance ciphertext; the sender keeps
    /// this private — it is the `before` witness of their next transfer.
    pub sender_after_witness: HiddenAmountWitness,
}

/// Everything the receiver produces in phase two.
#[derive(Clone, Debug)]
pub struct ReceiverAcceptanceArtifacts {
    pub bundle: UpdateProposalBundle,
    pub next_state: OffchainState,
    /// The opening of the receiver's new balance ciphertext.
    pub receiver_after_witness: HiddenAmountWitness,
}

fn participant_position(
    participants: &[ParticipantLeaf],
    participant_index: u16,
) -> Result<usize, ChannelStateError> {
    participants
        .iter()
        .position(|leaf| leaf.participant_index == participant_index)
        .ok_or(ChannelStateError::ParticipantNotFound(participant_index))
}

pub fn propose_transfer_update<R: Rng>(
    rng: &mut R,
    system: &PreparedChannelSystem,
    prev_state: &OffchainState,
    sender_index: u16,
    receiver_index: u16,
    sender_before_witness: &HiddenAmountWitness,
    delta: u64,
) -> Result<SenderTransferArtifacts, ChannelStateError> {
    if sender_index == receiver_index {
        return Err(ChannelStateError::InvalidParticipantIndices);
    }
    let sender_pos = participant_position(&prev_state.participants, sender_index)?;
    participant_position(&prev_state.participants, receiver_index)?;

    let sender_before_ciphertext = &prev_state.participants[sender_pos].balance_ciphertext;
    verify_witness_matches_ciphertext(system, sender_before_witness, sender_before_ciphertext)?;
    let sender_after_amount = apply_amount_to_sender_balance(sender_before_witness.amount, delta)?;

    let (amount_ciphertext, amount_witness) = encrypt_amount(rng, system, delta)?;
    let (sender_after_ciphertext, sender_after_witness) =
        encrypt_amount(rng, system, sender_after_amount)?;
    // prev leaf = new leaf + delta: conservation and no-underflow, publicly
    // verifiable against the signed previous state.
    let sender_transfer_proof = prove_transfer(
        system,
        (sender_before_ciphertext, sender_before_witness),
        (&amount_ciphertext, &amount_witness),
        (&sender_after_ciphertext, &sender_after_witness),
    )?;

    let next_version = prev_state.version + 1;
    let proposal = TransferProposal {
        channel_id: prev_state.channel_id,
        next_version,
        prev_state_hash: state_signing_hash(prev_state),
        sender_index,
        receiver_index,
        amount_ciphertext,
        sender_after_ciphertext,
        sender_transfer_proof,
        proof_format_version: PROOF_FORMAT_VERSION,
    };
    let receiver_share = ReceiverWitnessShare {
        channel_id: prev_state.channel_id,
        next_version,
        sender_index,
        receiver_index,
        delta,
        r: amount_witness.encryption.r.clone(),
        e1u: amount_witness.encryption.e1u.clone(),
        e1v: amount_witness.encryption.e1v.clone(),
        e2u: amount_witness.encryption.e2u.clone(),
        e2v: amount_witness.encryption.e2v.clone(),
    };

    Ok(SenderTransferArtifacts {
        proposal,
        receiver_share,
        sender_after_witness,
    })
}

pub fn accept_transfer_update<R: Rng>(
    rng: &mut R,
    system: &PreparedChannelSystem,
    prev_state: &OffchainState,
    proposal: &TransferProposal,
    share: &ReceiverWitnessShare,
    receiver_before_witness: &HiddenAmountWitness,
) -> Result<ReceiverAcceptanceArtifacts, ChannelStateError> {
    if proposal.channel_id != prev_state.channel_id {
        return Err(ChannelStateError::ChannelIdMismatch);
    }
    if proposal.next_version != prev_state.version + 1 {
        return Err(ChannelStateError::NextVersionMismatch);
    }
    if proposal.prev_state_hash != state_signing_hash(prev_state) {
        return Err(ChannelStateError::PrevStateHashMismatch);
    }
    if proposal.proof_format_version != PROOF_FORMAT_VERSION {
        return Err(ChannelStateError::UnsupportedProofFormat(
            proposal.proof_format_version,
        ));
    }
    if proposal.sender_index == proposal.receiver_index {
        return Err(ChannelStateError::InvalidParticipantIndices);
    }
    if share.channel_id != proposal.channel_id
        || share.next_version != proposal.next_version
        || share.sender_index != proposal.sender_index
        || share.receiver_index != proposal.receiver_index
    {
        return Err(ChannelStateError::ReceiverWitnessShareMismatch);
    }

    // The share must open exactly the published amount ciphertext; the
    // rebuilt witness then feeds the receiver's own transfer proof.
    let (share_ciphertext, amount_witness) = witness_share_to_witness(system, share)?;
    if share_ciphertext != proposal.amount_ciphertext {
        return Err(ChannelStateError::ReceiverWitnessShareMismatch);
    }

    let sender_pos = participant_position(&prev_state.participants, proposal.sender_index)?;
    let receiver_pos = participant_position(&prev_state.participants, proposal.receiver_index)?;
    verify_transfer_proof(
        system,
        &prev_state.participants[sender_pos].balance_ciphertext,
        &proposal.amount_ciphertext,
        &proposal.sender_after_ciphertext,
        &proposal.sender_transfer_proof,
    )
    .map_err(|_| ChannelStateError::SenderProofRejected)?;

    let receiver_before_ciphertext = &prev_state.participants[receiver_pos].balance_ciphertext;
    verify_witness_matches_ciphertext(system, receiver_before_witness, receiver_before_ciphertext)?;
    let receiver_after_amount =
        apply_amount_to_receiver_balance(receiver_before_witness.amount, share.delta)?;
    let (receiver_after_ciphertext, receiver_after_witness) =
        encrypt_amount(rng, system, receiver_after_amount)?;
    // new leaf = old leaf + delta, with the roles (before := new, after :=
    // old) so the same conservation AIR proves the receiver-side addition.
    let receiver_transfer_proof = prove_transfer(
        system,
        (&receiver_after_ciphertext, &receiver_after_witness),
        (&proposal.amount_ciphertext, &amount_witness),
        (receiver_before_ciphertext, receiver_before_witness),
    )?;

    let mut next_participants = Vec::with_capacity(prev_state.participants.len());
    for (position, prev_leaf) in prev_state.participants.iter().enumerate() {
        let mut next_leaf = prev_leaf.clone();
        next_leaf.state_version = proposal.next_version;
        if position == sender_pos {
            next_leaf.balance_ciphertext = proposal.sender_after_ciphertext.clone();
        } else if position == receiver_pos {
            next_leaf.balance_ciphertext = receiver_after_ciphertext.clone();
        }
        next_participants.push(next_leaf);
    }

    let bundle = UpdateProposalBundle {
        channel_id: proposal.channel_id,
        next_version: proposal.next_version,
        prev_state_hash: proposal.prev_state_hash,
        sender_index: proposal.sender_index,
        receiver_index: proposal.receiver_index,
        amount_ciphertext: proposal.amount_ciphertext.clone(),
        sender_transfer_proof: proposal.sender_transfer_proof.clone(),
        receiver_transfer_proof,
        next_participants,
        proof_format_version: PROOF_FORMAT_VERSION,
    };
    let next_state = state_with_computed_root(
        prev_state.channel_id,
        bundle.next_version,
        bundle.prev_state_hash,
        bundle.next_participants.clone(),
        transition_meta_hash(&bundle),
    );

    Ok(ReceiverAcceptanceArtifacts {
        bundle,
        next_state,
        receiver_after_witness,
    })
}

/// Validation every participant runs before signing the next state. Both
/// transfer proofs are checked against the previous signed state's leaves
/// and the shared amount ciphertext, so conservation
/// (`sender loses delta, receiver gains delta, nothing else moves`) is
/// third-party verifiable.
pub fn verify_update_bundle(
    system: &PreparedChannelSystem,
    prev_state: &OffchainState,
    bundle: &UpdateProposalBundle,
) -> Result<OffchainState, ChannelStateError> {
    if bundle.channel_id != prev_state.channel_id {
        return Err(ChannelStateError::ChannelIdMismatch);
    }
    if bundle.next_version != prev_state.version + 1 {
        return Err(ChannelStateError::NextVersionMismatch);
    }
    if bundle.prev_state_hash != state_signing_hash(prev_state) {
        return Err(ChannelStateError::PrevStateHashMismatch);
    }
    if bundle.proof_format_version != PROOF_FORMAT_VERSION {
        return Err(ChannelStateError::UnsupportedProofFormat(
            bundle.proof_format_version,
        ));
    }
    if bundle.next_participants.len() != prev_state.participants.len() {
        return Err(ChannelStateError::ParticipantCountMismatch);
    }

    let sender_pos = participant_position(&bundle.next_participants, bundle.sender_index)?;
    let receiver_pos = participant_position(&bundle.next_participants, bundle.receiver_index)?;
    if sender_pos == receiver_pos {
        return Err(ChannelStateError::InvalidParticipantIndices);
    }

    for (prev_leaf, next_leaf) in prev_state
        .participants
        .iter()
        .zip(&bundle.next_participants)
    {
        if next_leaf.channel_id != prev_state.channel_id
            || next_leaf.state_version != bundle.next_version
            || next_leaf.participant_index != prev_leaf.participant_index
            || next_leaf.withdraw_key != prev_leaf.withdraw_key
        {
            return Err(ChannelStateError::UnexpectedParticipantMetadata(
                prev_leaf.participant_index,
            ));
        }
        if next_leaf.participant_index != bundle.sender_index
            && next_leaf.participant_index != bundle.receiver_index
            && next_leaf.balance_ciphertext != prev_leaf.balance_ciphertext
        {
            return Err(ChannelStateError::UnexpectedUnchangedCiphertext(
                prev_leaf.participant_index,
            ));
        }
    }

    // Sender side: prev leaf = new leaf + delta.
    verify_transfer_proof(
        system,
        &prev_state.participants[sender_pos].balance_ciphertext,
        &bundle.amount_ciphertext,
        &bundle.next_participants[sender_pos].balance_ciphertext,
        &bundle.sender_transfer_proof,
    )
    .map_err(|_| ChannelStateError::SenderProofRejected)?;

    // Receiver side: new leaf = prev leaf + delta (same amount ciphertext).
    verify_transfer_proof(
        system,
        &bundle.next_participants[receiver_pos].balance_ciphertext,
        &bundle.amount_ciphertext,
        &prev_state.participants[receiver_pos].balance_ciphertext,
        &bundle.receiver_transfer_proof,
    )
    .map_err(|_| ChannelStateError::ReceiverProofRejected)?;

    Ok(state_with_computed_root(
        prev_state.channel_id,
        bundle.next_version,
        bundle.prev_state_hash,
        bundle.next_participants.clone(),
        transition_meta_hash(bundle),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use channel_types::Hash32;
    use rand::SeedableRng;
    use rand::rngs::SmallRng;
    use regev_adapter::{SecurityLevel, generate_channel_encryption_key, prepare_channel_system};

    const RING_DIMENSION: usize = 128;
    const CHANNEL_ID: Hash32 = [7_u8; 32];

    struct Fixture {
        system: PreparedChannelSystem,
        rng: SmallRng,
        prev_state: OffchainState,
        witnesses: Vec<HiddenAmountWitness>,
    }

    fn fixture(balances: &[u64]) -> Fixture {
        let mut rng = SmallRng::seed_from_u64(42);
        let (encryption_key, _) =
            generate_channel_encryption_key(&mut rng, RING_DIMENSION).expect("keygen");
        let system = prepare_channel_system(&encryption_key, SecurityLevel::Test).expect("prepare");

        let mut participants = Vec::new();
        let mut witnesses = Vec::new();
        for (index, &balance) in balances.iter().enumerate() {
            let (ciphertext, witness) =
                encrypt_amount(&mut rng, &system, balance).expect("encrypt");
            participants.push(ParticipantLeaf {
                channel_id: CHANNEL_ID,
                state_version: 0,
                participant_index: index as u16,
                withdraw_key: [index as u8; 20],
                balance_ciphertext: ciphertext,
            });
            witnesses.push(witness);
        }
        let prev_state =
            state_with_computed_root(CHANNEL_ID, 0, [0_u8; 32], participants, [1_u8; 32]);

        Fixture {
            system,
            rng,
            prev_state,
            witnesses,
        }
    }

    #[test]
    fn propose_accept_and_verify_three_party_transfer() {
        let mut fx = fixture(&[500, 100, 75]);

        let sender_artifacts = propose_transfer_update(
            &mut fx.rng,
            &fx.system,
            &fx.prev_state,
            0,
            1,
            &fx.witnesses[0],
            25,
        )
        .expect("proposal should be built");
        assert_eq!(sender_artifacts.sender_after_witness.amount, 475);

        let receiver_artifacts = accept_transfer_update(
            &mut fx.rng,
            &fx.system,
            &fx.prev_state,
            &sender_artifacts.proposal,
            &sender_artifacts.receiver_share,
            &fx.witnesses[1],
        )
        .expect("acceptance should be built");
        assert_eq!(receiver_artifacts.receiver_after_witness.amount, 125);

        let verified_state =
            verify_update_bundle(&fx.system, &fx.prev_state, &receiver_artifacts.bundle)
                .expect("bundle should verify");
        assert_eq!(verified_state, receiver_artifacts.next_state);

        // The parties' retained witnesses open their new leaves.
        verify_witness_matches_ciphertext(
            &fx.system,
            &sender_artifacts.sender_after_witness,
            &receiver_artifacts.bundle.next_participants[0].balance_ciphertext,
        )
        .expect("sender witness opens new sender leaf");
        verify_witness_matches_ciphertext(
            &fx.system,
            &receiver_artifacts.receiver_after_witness,
            &receiver_artifacts.bundle.next_participants[1].balance_ciphertext,
        )
        .expect("receiver witness opens new receiver leaf");
        // The third participant's leaf is untouched.
        assert_eq!(
            receiver_artifacts.bundle.next_participants[2].balance_ciphertext,
            fx.prev_state.participants[2].balance_ciphertext
        );
    }

    #[test]
    fn consecutive_transfers_chain_witnesses() {
        // The sender's retained witness from hop 1 proves hop 2.
        let mut fx = fixture(&[500, 100]);

        let hop1 = propose_transfer_update(
            &mut fx.rng,
            &fx.system,
            &fx.prev_state,
            0,
            1,
            &fx.witnesses[0],
            25,
        )
        .expect("hop1 proposal");
        let hop1_accept = accept_transfer_update(
            &mut fx.rng,
            &fx.system,
            &fx.prev_state,
            &hop1.proposal,
            &hop1.receiver_share,
            &fx.witnesses[1],
        )
        .expect("hop1 acceptance");
        let state1 = verify_update_bundle(&fx.system, &fx.prev_state, &hop1_accept.bundle)
            .expect("hop1 verifies");

        // Hop 2: previous receiver pays back 60 using their hop-1 witness.
        let hop2 = propose_transfer_update(
            &mut fx.rng,
            &fx.system,
            &state1,
            1,
            0,
            &hop1_accept.receiver_after_witness,
            60,
        )
        .expect("hop2 proposal");
        let hop2_accept = accept_transfer_update(
            &mut fx.rng,
            &fx.system,
            &state1,
            &hop2.proposal,
            &hop2.receiver_share,
            &hop1.sender_after_witness,
        )
        .expect("hop2 acceptance");
        let state2 =
            verify_update_bundle(&fx.system, &state1, &hop2_accept.bundle).expect("hop2 verifies");

        assert_eq!(state2.version, 2);
        assert_eq!(hop2.sender_after_witness.amount, 65);
        assert_eq!(hop2_accept.receiver_after_witness.amount, 535);
    }

    #[test]
    fn overdraft_is_rejected_at_proposal() {
        let mut fx = fixture(&[10, 100]);
        assert!(matches!(
            propose_transfer_update(
                &mut fx.rng,
                &fx.system,
                &fx.prev_state,
                0,
                1,
                &fx.witnesses[0],
                20,
            ),
            Err(ChannelStateError::Proof(RegevAdapterError::AmountUnderflow))
        ));
    }

    #[test]
    fn tampered_receiver_share_is_rejected() {
        let mut fx = fixture(&[500, 100]);
        let sender_artifacts = propose_transfer_update(
            &mut fx.rng,
            &fx.system,
            &fx.prev_state,
            0,
            1,
            &fx.witnesses[0],
            25,
        )
        .expect("proposal should be built");

        let mut tampered_share = sender_artifacts.receiver_share.clone();
        tampered_share.delta += 1;

        assert!(matches!(
            accept_transfer_update(
                &mut fx.rng,
                &fx.system,
                &fx.prev_state,
                &sender_artifacts.proposal,
                &tampered_share,
                &fx.witnesses[1],
            ),
            Err(ChannelStateError::ReceiverWitnessShareMismatch)
        ));
    }

    #[test]
    fn tampered_sender_proof_is_rejected_by_receiver() {
        let mut fx = fixture(&[500, 100]);
        let sender_artifacts = propose_transfer_update(
            &mut fx.rng,
            &fx.system,
            &fx.prev_state,
            0,
            1,
            &fx.witnesses[0],
            25,
        )
        .expect("proposal should be built");

        let mut tampered = sender_artifacts.proposal.clone();
        let last = tampered.sender_transfer_proof.len() - 1;
        tampered.sender_transfer_proof[last] ^= 0x01;

        assert!(matches!(
            accept_transfer_update(
                &mut fx.rng,
                &fx.system,
                &fx.prev_state,
                &tampered,
                &sender_artifacts.receiver_share,
                &fx.witnesses[1],
            ),
            Err(ChannelStateError::SenderProofRejected)
        ));
    }

    #[test]
    fn sender_proof_must_bind_to_the_signed_previous_leaf() {
        // A malicious sender proves a perfectly self-consistent transfer
        // (1000 = 975 + 25) — but starting from a fabricated `before`
        // ciphertext instead of their actual leaf (which holds 500). The
        // receiver must reject it, because the proof is checked against the
        // leaf in the signed previous state.
        let mut fx = fixture(&[500, 100]);

        let (fake_before_ct, fake_before_w) =
            encrypt_amount(&mut fx.rng, &fx.system, 1_000).expect("encrypt");
        let (amount_ct, amount_w) = encrypt_amount(&mut fx.rng, &fx.system, 25).expect("encrypt");
        let (after_ct, after_w) = encrypt_amount(&mut fx.rng, &fx.system, 975).expect("encrypt");
        let forged_proof = prove_transfer(
            &fx.system,
            (&fake_before_ct, &fake_before_w),
            (&amount_ct, &amount_w),
            (&after_ct, &after_w),
        )
        .expect("forged proof is internally consistent");

        let proposal = TransferProposal {
            channel_id: CHANNEL_ID,
            next_version: 1,
            prev_state_hash: state_signing_hash(&fx.prev_state),
            sender_index: 0,
            receiver_index: 1,
            amount_ciphertext: amount_ct,
            sender_after_ciphertext: after_ct,
            sender_transfer_proof: forged_proof,
            proof_format_version: PROOF_FORMAT_VERSION,
        };
        let share = ReceiverWitnessShare {
            channel_id: CHANNEL_ID,
            next_version: 1,
            sender_index: 0,
            receiver_index: 1,
            delta: 25,
            r: amount_w.encryption.r.clone(),
            e1u: amount_w.encryption.e1u.clone(),
            e1v: amount_w.encryption.e1v.clone(),
            e2u: amount_w.encryption.e2u.clone(),
            e2v: amount_w.encryption.e2v.clone(),
        };

        assert!(matches!(
            accept_transfer_update(
                &mut fx.rng,
                &fx.system,
                &fx.prev_state,
                &proposal,
                &share,
                &fx.witnesses[1],
            ),
            Err(ChannelStateError::SenderProofRejected)
        ));
    }

    fn accepted_bundle(fx: &mut Fixture) -> UpdateProposalBundle {
        let sender_artifacts = propose_transfer_update(
            &mut fx.rng,
            &fx.system,
            &fx.prev_state,
            0,
            1,
            &fx.witnesses[0],
            25,
        )
        .expect("proposal should be built");
        accept_transfer_update(
            &mut fx.rng,
            &fx.system,
            &fx.prev_state,
            &sender_artifacts.proposal,
            &sender_artifacts.receiver_share,
            &fx.witnesses[1],
        )
        .expect("acceptance should be built")
        .bundle
    }

    #[test]
    fn tampered_unchanged_participant_is_rejected() {
        let mut fx = fixture(&[500, 100, 75]);
        let mut bundle = accepted_bundle(&mut fx);
        bundle.next_participants[2].balance_ciphertext.c1[0] ^= 1;

        assert!(matches!(
            verify_update_bundle(&fx.system, &fx.prev_state, &bundle),
            Err(ChannelStateError::UnexpectedUnchangedCiphertext(2))
        ));
    }

    #[test]
    fn tampered_sender_leaf_is_rejected() {
        let mut fx = fixture(&[500, 100]);
        let mut bundle = accepted_bundle(&mut fx);
        bundle.next_participants[0].balance_ciphertext.c2[0] ^= 1;

        assert!(matches!(
            verify_update_bundle(&fx.system, &fx.prev_state, &bundle),
            Err(ChannelStateError::SenderProofRejected)
        ));
    }

    #[test]
    fn tampered_receiver_leaf_is_rejected() {
        let mut fx = fixture(&[500, 100]);
        let mut bundle = accepted_bundle(&mut fx);
        bundle.next_participants[1].balance_ciphertext.c2[0] ^= 1;

        assert!(matches!(
            verify_update_bundle(&fx.system, &fx.prev_state, &bundle),
            Err(ChannelStateError::ReceiverProofRejected)
        ));
    }

    #[test]
    fn swapped_proofs_are_rejected() {
        let mut fx = fixture(&[500, 100]);
        let mut bundle = accepted_bundle(&mut fx);
        core::mem::swap(
            &mut bundle.sender_transfer_proof,
            &mut bundle.receiver_transfer_proof,
        );

        assert!(verify_update_bundle(&fx.system, &fx.prev_state, &bundle).is_err());
    }

    #[test]
    fn tampered_amount_ciphertext_is_rejected() {
        let mut fx = fixture(&[500, 100]);
        let mut bundle = accepted_bundle(&mut fx);
        bundle.amount_ciphertext.c1[0] ^= 1;

        assert!(matches!(
            verify_update_bundle(&fx.system, &fx.prev_state, &bundle),
            Err(ChannelStateError::SenderProofRejected)
        ));
    }
}
