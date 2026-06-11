use sha3::{Digest, Keccak256};

pub type Hash32 = [u8; 32];
pub type Address20 = [u8; 20];
pub type SigningPublicKey = [u8; 32];

/// A Regev (Ring-LWE) ciphertext `(c1, c2)` over `Z_q[x]/(x^n + 1)` holding
/// one hidden amount. Coefficients are canonical BabyBear residues
/// (`q = 2^31 - 2^27 + 1`); the amount is bit-decomposed into the low
/// message coefficients.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BalanceCiphertext {
    pub c1: Vec<u32>,
    pub c2: Vec<u32>,
}

impl BalanceCiphertext {
    pub fn ring_dimension(&self) -> usize {
        self.c1.len()
    }
}

/// The channel-wide Regev encryption key `(a, b = a·s + e)` all balance
/// ciphertexts are encrypted under. The matching decryption key is not
/// required for channel operation; participants track their own balances
/// through the encryption witnesses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelEncryptionKey {
    pub a: Vec<u32>,
    pub b: Vec<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChannelParams {
    pub channel_id: Hash32,
    pub asset_id: Hash32,
    pub participant_count: u16,
    pub participants: Vec<Participant>,
    pub challenge_period: u64,
    pub settlement_contract: Address20,
    pub total_balance_verifier: Address20,
    pub proof_system_id: Hash32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Participant {
    pub index: u16,
    pub signing_key: SigningPublicKey,
    pub withdraw_key: Address20,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParticipantLeaf {
    pub channel_id: Hash32,
    pub state_version: u64,
    pub participant_index: u16,
    pub withdraw_key: Address20,
    pub balance_ciphertext: BalanceCiphertext,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OffchainState {
    pub channel_id: Hash32,
    pub version: u64,
    pub prev_state_hash: Hash32,
    pub participant_root: Hash32,
    pub participants: Vec<ParticipantLeaf>,
    pub transition_meta_hash: Hash32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParticipantSignature {
    pub participant_index: u16,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedState {
    pub state: OffchainState,
    pub signatures: Vec<ParticipantSignature>,
}

/// The sender's half of a transfer: the encrypted amount, the sender's
/// re-encrypted post-transfer balance, and one transfer STARK proving that
/// all three ciphertexts (previous leaf, amount, new leaf) are well-formed
/// and that `sender_before = sender_after + delta` as n-bit integers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransferProposal {
    pub channel_id: Hash32,
    pub next_version: u64,
    pub prev_state_hash: Hash32,
    pub sender_index: u16,
    pub receiver_index: u16,
    pub amount_ciphertext: BalanceCiphertext,
    pub sender_after_ciphertext: BalanceCiphertext,
    /// Transfer proof for
    /// `(prev sender leaf, amount_ciphertext, sender_after_ciphertext)`.
    pub sender_transfer_proof: Vec<u8>,
    pub proof_format_version: u32,
}

/// The completed update: the receiver verified the amount through the
/// witness share and contributed their own re-encrypted balance together
/// with a second transfer proof (`receiver_after = receiver_before + delta`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpdateProposalBundle {
    pub channel_id: Hash32,
    pub next_version: u64,
    pub prev_state_hash: Hash32,
    pub sender_index: u16,
    pub receiver_index: u16,
    pub amount_ciphertext: BalanceCiphertext,
    /// Transfer proof binding the previous sender leaf, the amount
    /// ciphertext and the new sender leaf: `before = after + delta`.
    pub sender_transfer_proof: Vec<u8>,
    /// Transfer proof binding the new receiver leaf, the amount ciphertext
    /// and the previous receiver leaf: `new = old + delta`.
    pub receiver_transfer_proof: Vec<u8>,
    pub next_participants: Vec<ParticipantLeaf>,
    pub proof_format_version: u32,
}

/// Private data the sender hands the receiver: the transfer amount and the
/// full encryption randomness of the amount ciphertext, so the receiver can
/// re-encrypt deterministically and confirm the published ciphertext
/// actually encrypts `delta`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceiverWitnessShare {
    pub channel_id: Hash32,
    pub next_version: u64,
    pub sender_index: u16,
    pub receiver_index: u16,
    pub delta: u64,
    /// Ternary encryption randomness of the amount ciphertext.
    pub r: Vec<i8>,
    /// CBD(2) noise halves for `c1` (`e1 = e1u - e1v`).
    pub e1u: Vec<u8>,
    pub e1v: Vec<u8>,
    /// CBD(2) noise halves for `c2`.
    pub e2u: Vec<u8>,
    pub e2v: Vec<u8>,
}

pub fn empty_hash() -> Hash32 {
    hash_bytes(b"mpc:empty:v1")
}

pub fn hash_bytes(bytes: &[u8]) -> Hash32 {
    let digest = Keccak256::digest(bytes);
    digest.into()
}

fn extend_with_ciphertext(bytes: &mut Vec<u8>, ciphertext: &BalanceCiphertext) {
    bytes.extend_from_slice(&(ciphertext.c1.len() as u32).to_be_bytes());
    for coefficient in &ciphertext.c1 {
        bytes.extend_from_slice(&coefficient.to_be_bytes());
    }
    bytes.extend_from_slice(&(ciphertext.c2.len() as u32).to_be_bytes());
    for coefficient in &ciphertext.c2 {
        bytes.extend_from_slice(&coefficient.to_be_bytes());
    }
}

pub fn leaf_hash(leaf: &ParticipantLeaf) -> Hash32 {
    let mut bytes =
        Vec::with_capacity(32 + 8 + 2 + 20 + 8 + 8 * leaf.balance_ciphertext.ring_dimension() + 32);
    bytes.extend_from_slice(b"mpc:participant-leaf:v2");
    bytes.extend_from_slice(&leaf.channel_id);
    bytes.extend_from_slice(&leaf.state_version.to_be_bytes());
    bytes.extend_from_slice(&leaf.participant_index.to_be_bytes());
    bytes.extend_from_slice(&leaf.withdraw_key);
    extend_with_ciphertext(&mut bytes, &leaf.balance_ciphertext);
    hash_bytes(&bytes)
}

pub fn merkle_root(leaves: &[ParticipantLeaf]) -> Hash32 {
    if leaves.is_empty() {
        return empty_hash();
    }

    let mut level: Vec<Hash32> = leaves.iter().map(leaf_hash).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            let left = level[i];
            let right = if i + 1 < level.len() {
                level[i + 1]
            } else {
                level[i]
            };

            let mut bytes = Vec::with_capacity(32 + 32 + 20);
            bytes.extend_from_slice(b"mpc:merkle-node:v1");
            bytes.extend_from_slice(&left);
            bytes.extend_from_slice(&right);
            next.push(hash_bytes(&bytes));
            i += 2;
        }
        level = next;
    }

    level[0]
}

pub fn transition_meta_hash(bundle: &UpdateProposalBundle) -> Hash32 {
    let mut bytes = Vec::with_capacity(
        32 + 8
            + 32
            + 2
            + 2
            + 8
            + 8 * bundle.amount_ciphertext.ring_dimension()
            + bundle.sender_transfer_proof.len()
            + bundle.receiver_transfer_proof.len()
            + 4,
    );
    bytes.extend_from_slice(b"mpc:transition-meta:v3");
    bytes.extend_from_slice(&bundle.channel_id);
    bytes.extend_from_slice(&bundle.next_version.to_be_bytes());
    bytes.extend_from_slice(&bundle.prev_state_hash);
    bytes.extend_from_slice(&bundle.sender_index.to_be_bytes());
    bytes.extend_from_slice(&bundle.receiver_index.to_be_bytes());
    extend_with_ciphertext(&mut bytes, &bundle.amount_ciphertext);
    bytes.extend_from_slice(&bundle.proof_format_version.to_be_bytes());
    bytes.extend_from_slice(&(bundle.sender_transfer_proof.len() as u64).to_be_bytes());
    bytes.extend_from_slice(&bundle.sender_transfer_proof);
    bytes.extend_from_slice(&(bundle.receiver_transfer_proof.len() as u64).to_be_bytes());
    bytes.extend_from_slice(&bundle.receiver_transfer_proof);
    hash_bytes(&bytes)
}

pub fn state_signing_hash(state: &OffchainState) -> Hash32 {
    let mut bytes = Vec::with_capacity(32 + 8 + 32 + 32 + 32 + 4 + (32 * state.participants.len()));
    bytes.extend_from_slice(b"mpc:offchain-state:v1");
    bytes.extend_from_slice(&state.channel_id);
    bytes.extend_from_slice(&state.version.to_be_bytes());
    bytes.extend_from_slice(&state.prev_state_hash);
    bytes.extend_from_slice(&state.participant_root);
    bytes.extend_from_slice(&state.transition_meta_hash);
    bytes.extend_from_slice(&(state.participants.len() as u32).to_be_bytes());
    for leaf in &state.participants {
        bytes.extend_from_slice(&leaf_hash(leaf));
    }
    hash_bytes(&bytes)
}

pub fn state_with_computed_root(
    channel_id: Hash32,
    version: u64,
    prev_state_hash: Hash32,
    participants: Vec<ParticipantLeaf>,
    transition_meta_hash: Hash32,
) -> OffchainState {
    let participant_root = merkle_root(&participants);
    OffchainState {
        channel_id,
        version,
        prev_state_hash,
        participant_root,
        participants,
        transition_meta_hash,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash32(byte: u8) -> Hash32 {
        [byte; 32]
    }

    fn address20(byte: u8) -> Address20 {
        [byte; 20]
    }

    fn ciphertext(seed: u32) -> BalanceCiphertext {
        BalanceCiphertext {
            c1: (0..8)
                .map(|i| seed.wrapping_mul(31).wrapping_add(i))
                .collect(),
            c2: (0..8)
                .map(|i| seed.wrapping_mul(17).wrapping_add(i))
                .collect(),
        }
    }

    fn leaf(index: u16, ciphertext_seed: u32) -> ParticipantLeaf {
        ParticipantLeaf {
            channel_id: hash32(9),
            state_version: 3,
            participant_index: index,
            withdraw_key: address20(index as u8),
            balance_ciphertext: ciphertext(ciphertext_seed),
        }
    }

    #[test]
    fn identical_state_hash_is_stable() {
        let participants = vec![leaf(0, 10), leaf(1, 20), leaf(2, 30)];
        let state =
            state_with_computed_root(hash32(1), 7, hash32(2), participants.clone(), hash32(3));
        let same_state = state_with_computed_root(hash32(1), 7, hash32(2), participants, hash32(3));

        assert_eq!(state.participant_root, same_state.participant_root);
        assert_eq!(state_signing_hash(&state), state_signing_hash(&same_state));
    }

    #[test]
    fn participant_order_changes_root_and_state_hash() {
        let ordered = vec![leaf(0, 10), leaf(1, 20), leaf(2, 30)];
        let reordered = vec![leaf(1, 20), leaf(0, 10), leaf(2, 30)];
        let state_a = state_with_computed_root(hash32(1), 7, hash32(2), ordered, hash32(3));
        let state_b = state_with_computed_root(hash32(1), 7, hash32(2), reordered, hash32(3));

        assert_ne!(state_a.participant_root, state_b.participant_root);
        assert_ne!(state_signing_hash(&state_a), state_signing_hash(&state_b));
    }

    #[test]
    fn mutating_a_leaf_changes_the_merkle_root() {
        let original = vec![leaf(0, 10), leaf(1, 20), leaf(2, 30)];
        let mut mutated = original.clone();
        mutated[1].balance_ciphertext.c2[0] ^= 1;

        assert_ne!(merkle_root(&original), merkle_root(&mutated));
    }

    #[test]
    fn transition_meta_hash_changes_with_bundle_contents() {
        let base = UpdateProposalBundle {
            channel_id: hash32(1),
            next_version: 2,
            prev_state_hash: hash32(3),
            sender_index: 0,
            receiver_index: 1,
            amount_ciphertext: ciphertext(11),
            sender_transfer_proof: vec![9, 9],
            receiver_transfer_proof: vec![8, 8, 8],
            next_participants: vec![leaf(0, 10), leaf(1, 20)],
            proof_format_version: 4,
        };
        let mut changed = base.clone();
        changed.amount_ciphertext.c1[0] ^= 1;
        assert_ne!(transition_meta_hash(&base), transition_meta_hash(&changed));

        let mut moved_byte = base.clone();
        moved_byte.sender_transfer_proof = vec![9, 9, 8];
        moved_byte.receiver_transfer_proof = vec![8, 8];
        assert_ne!(
            transition_meta_hash(&base),
            transition_meta_hash(&moved_byte)
        );
    }
}
