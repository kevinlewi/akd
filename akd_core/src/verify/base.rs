// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

//! Base functionality for verification operations (membership, non-membership, etc)

use super::VerificationError;

use crate::configuration::Configuration;
use crate::ecvrf::{Proof, VrfError};
use crate::hash::Digest;
use crate::{
    AkdLabel, AkdValue, AzksValue, Direction, MembershipProof, NodeLabel, NonMembershipProof,
    VersionFreshness,
};

#[cfg(feature = "nostd")]
use alloc::format;
#[cfg(feature = "nostd")]
use alloc::string::ToString;
use core::convert::TryFrom;

/// Verifies a membership proof with respect to a root hash
///
/// Note: this function is only exposed for testing purposes and not meant to be used
/// in a production setting on its own
#[cfg(feature = "public_tests")]
pub fn verify_membership_for_tests_only<TC: Configuration>(
    root_hash: Digest,
    proof: &MembershipProof,
) -> Result<(), VerificationError> {
    verify_membership::<TC>(root_hash, proof)
}

pub(crate) fn verify_membership<TC: Configuration>(
    root_hash: Digest,
    proof: &MembershipProof,
) -> Result<(), VerificationError> {
    let mut curr_val = proof.hash_val;
    let mut curr_label = proof.label;

    for sibling_proof in proof.sibling_proofs.iter().rev() {
        // The parent's label must be a strict prefix of the current label, with the
        // next bit of the current label matching the claimed direction.
        if Direction::try_from(sibling_proof.label.get_prefix_ordering(curr_label)).ok()
            != Some(sibling_proof.direction)
        {
            return Err(VerificationError::MembershipProof(format!(
                "Membership proof for label {:?} has a sibling proof inconsistent with its path",
                proof.label
            )));
        }
        let sibling = sibling_proof.siblings[0];
        let (left_val, left_label, right_val, right_label) = match sibling_proof.direction {
            Direction::Left => (
                curr_val,
                curr_label.value::<TC>(),
                sibling.value,
                sibling.label.value::<TC>(),
            ),
            Direction::Right => (
                sibling.value,
                sibling.label.value::<TC>(),
                curr_val,
                curr_label.value::<TC>(),
            ),
        };
        curr_val =
            TC::compute_parent_hash_from_children(&left_val, &left_label, &right_val, &right_label);
        curr_label = sibling_proof.label;
    }

    // The path must end at the root. Otherwise a proof without siblings would
    // carry the root's value for any label.
    if curr_label != NodeLabel::root() {
        return Err(VerificationError::MembershipProof(format!(
            "Membership proof for label {:?} does not end at the root",
            proof.label
        )));
    }

    if TC::compute_root_hash_from_val(&curr_val) == root_hash {
        Ok(())
    } else {
        Err(VerificationError::MembershipProof(format!(
            "Membership proof for label {:?} did not verify",
            proof.label
        )))
    }
}

/// Verifies a non-membership proof with respect to a root hash
///
/// Note: this function is only exposed for testing purposes and not meant to be used
/// in a production setting on its own
#[cfg(feature = "public_tests")]
pub fn verify_nonmembership_for_tests_only<TC: Configuration>(
    root_hash: Digest,
    proof: &NonMembershipProof,
) -> Result<(), VerificationError> {
    verify_nonmembership::<TC>(root_hash, proof)
}

pub(crate) fn verify_nonmembership<TC: Configuration>(
    root_hash: Digest,
    proof: &NonMembershipProof,
) -> Result<(), VerificationError> {
    // Verify that neither child's label is a prefix of (or equal to) the proof's label.
    // Otherwise longest_prefix is not the longest prefix in the tree, and the label could
    // still be present below that child. A missing child is represented by the empty label,
    // which has no bits and must be skipped.
    if proof
        .longest_prefix_children
        .iter()
        .any(|child| child.label != TC::empty_label() && child.label.is_prefix_of(&proof.label))
    {
        return Err(VerificationError::NonMembershipProof(
            "One of the children's labels is a prefix of the proof's label".to_string(),
        ));
    }

    // Verify that proof.longest_prefix is a prefix of the proof's label
    if !proof.longest_prefix.is_prefix_of(&proof.label) {
        return Err(VerificationError::NonMembershipProof(
            "Proof's longest prefix is not a prefix of the proof's label".to_string(),
        ));
    }

    // Verify that proof.longest_prefix is the longest common prefix of the children
    let mut lcp_children = proof.longest_prefix_children[0]
        .label
        .get_longest_common_prefix::<TC>(proof.longest_prefix_children[1].label);
    if lcp_children == TC::empty_label() {
        // This is a special case that only occurs when the lcp is the root node and
        // it is missing one of its children
        lcp_children = NodeLabel::root();
    }
    if proof.longest_prefix != lcp_children {
        return Err(VerificationError::NonMembershipProof(
            "longest_prefix != computed lcp".to_string(),
        ));
    }

    let lcp_hash = TC::compute_parent_hash_from_children(
        &proof.longest_prefix_children[0].value,
        &proof.longest_prefix_children[0].label.value::<TC>(),
        &proof.longest_prefix_children[1].value,
        &proof.longest_prefix_children[1].label.value::<TC>(),
    );
    if lcp_children != proof.longest_prefix_membership_proof.label
        || lcp_hash != proof.longest_prefix_membership_proof.hash_val
    {
        return Err(VerificationError::NonMembershipProof(
            "lcp_hash != longest_prefix_hash".to_string(),
        ));
    }
    verify_membership::<TC>(root_hash, &proof.longest_prefix_membership_proof)?;

    Ok(())
}

/// This function is called to verify that a given [NodeLabel] is indeed
/// the VRF for a given version (fresh or stale) for a [AkdLabel].
/// Hence, it also takes as input the server's public key.
fn verify_label<TC: Configuration>(
    vrf_public_key: &[u8],
    akd_label: &AkdLabel,
    freshness: VersionFreshness,
    version: u64,
    vrf_proof: &[u8],
    node_label: NodeLabel,
) -> Result<(), VerificationError> {
    let vrf_pk = crate::ecvrf::VRFPublicKey::try_from(vrf_public_key)?;
    let hashed_label = TC::get_hash_from_label_input(akd_label, freshness, version);

    // VRF proof verification (returns VRF hash output)
    let proof = Proof::try_from(vrf_proof)?;
    vrf_pk.verify(&proof, &hashed_label)?;
    let output: crate::ecvrf::Output = (&proof).into();

    if NodeLabel::new(output.to_truncated_bytes(), 256) != node_label {
        return Err(VerificationError::Vrf(VrfError::Verification(
            "Expected first 32 bytes of the proof output did NOT match the supplied label"
                .to_string(),
        )));
    }
    Ok(())
}

pub(crate) fn verify_existence<TC: Configuration>(
    vrf_public_key: &[u8],
    root_hash: Digest,
    akd_label: &AkdLabel,
    freshness: VersionFreshness,
    version: u64,
    vrf_proof: &[u8],
    membership_proof: &MembershipProof,
) -> Result<(), VerificationError> {
    verify_label::<TC>(
        vrf_public_key,
        akd_label,
        freshness,
        version,
        vrf_proof,
        membership_proof.label,
    )?;
    verify_membership::<TC>(root_hash, membership_proof)?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_existence_with_val<TC: Configuration>(
    vrf_public_key: &[u8],
    root_hash: Digest,
    akd_label: &AkdLabel,
    akd_value: &AkdValue,
    epoch: u64,
    commitment_nonce: &[u8],
    freshness: VersionFreshness,
    version: u64,
    vrf_proof: &[u8],
    membership_proof: &MembershipProof,
) -> Result<(), VerificationError> {
    if TC::hash_leaf_with_value(akd_value, epoch, commitment_nonce).0 != membership_proof.hash_val.0
    {
        return Err(VerificationError::MembershipProof(
            "Hash of plaintext value did not match existence proof hash".to_string(),
        ));
    }
    verify_existence::<TC>(
        vrf_public_key,
        root_hash,
        akd_label,
        freshness,
        version,
        vrf_proof,
        membership_proof,
    )?;

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_existence_with_commitment<TC: Configuration>(
    vrf_public_key: &[u8],
    root_hash: Digest,
    akd_label: &AkdLabel,
    commitment: AzksValue,
    epoch: u64,
    freshness: VersionFreshness,
    version: u64,
    vrf_proof: &[u8],
    membership_proof: &MembershipProof,
) -> Result<(), VerificationError> {
    if TC::hash_leaf_with_commitment(commitment, epoch).0 != membership_proof.hash_val.0 {
        return Err(VerificationError::MembershipProof(
            "Hash of plaintext value did not match existence proof hash".to_string(),
        ));
    }
    verify_existence::<TC>(
        vrf_public_key,
        root_hash,
        akd_label,
        freshness,
        version,
        vrf_proof,
        membership_proof,
    )?;

    Ok(())
}

pub(crate) fn verify_nonexistence<TC: Configuration>(
    vrf_public_key: &[u8],
    root_hash: Digest,
    akd_label: &AkdLabel,
    freshness: VersionFreshness,
    version: u64,
    vrf_proof: &[u8],
    nonmembership_proof: &NonMembershipProof,
) -> Result<(), VerificationError> {
    verify_label::<TC>(
        vrf_public_key,
        akd_label,
        freshness,
        version,
        vrf_proof,
        nonmembership_proof.label,
    )?;
    verify_nonmembership::<TC>(root_hash, nonmembership_proof)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AzksElement, SiblingProof, test_config_sync};
    #[cfg(feature = "nostd")]
    use alloc::vec;

    // A full-length label whose first bit is 0, and a sibling whose first bit is 1
    fn leaf_label() -> NodeLabel {
        NodeLabel::new([0x2au8; 32], 256)
    }

    fn sibling() -> AzksElement {
        AzksElement {
            label: NodeLabel::new([0xd5u8; 32], 256),
            value: AzksValue([7u8; 32]),
        }
    }

    fn leaf_val() -> AzksValue {
        AzksValue([3u8; 32])
    }

    /// Builds a single-step membership proof for `leaf_label()` and the root hash
    /// that it hashes to, with the leaf placed in `direction` below `parent`.
    fn single_step_proof<TC: Configuration>(
        parent: NodeLabel,
        direction: Direction,
    ) -> (Digest, MembershipProof) {
        let (label, val, sib) = (leaf_label(), leaf_val(), sibling());
        let root_val = match direction {
            Direction::Left => TC::compute_parent_hash_from_children(
                &val,
                &label.value::<TC>(),
                &sib.value,
                &sib.label.value::<TC>(),
            ),
            Direction::Right => TC::compute_parent_hash_from_children(
                &sib.value,
                &sib.label.value::<TC>(),
                &val,
                &label.value::<TC>(),
            ),
        };
        let proof = MembershipProof {
            label,
            hash_val: val,
            sibling_proofs: vec![SiblingProof {
                label: parent,
                siblings: [sib],
                direction,
            }],
        };
        (TC::compute_root_hash_from_val(&root_val), proof)
    }

    test_config_sync!(test_verify_membership_accepts_consistent_path);
    fn test_verify_membership_accepts_consistent_path<TC: Configuration>() {
        let (root_hash, proof) = single_step_proof::<TC>(NodeLabel::root(), Direction::Left);
        assert_eq!(Ok(()), verify_membership::<TC>(root_hash, &proof));

        // The root itself has a membership proof with no siblings
        let root_proof = MembershipProof {
            label: NodeLabel::root(),
            hash_val: leaf_val(),
            sibling_proofs: vec![],
        };
        let root_hash = TC::compute_root_hash_from_val(&leaf_val());
        assert_eq!(Ok(()), verify_membership::<TC>(root_hash, &root_proof));
    }

    test_config_sync!(test_verify_membership_rejects_zero_siblings_for_non_root);
    fn test_verify_membership_rejects_zero_siblings_for_non_root<TC: Configuration>() {
        let proof = MembershipProof {
            label: leaf_label(),
            hash_val: leaf_val(),
            sibling_proofs: vec![],
        };
        let root_hash = TC::compute_root_hash_from_val(&leaf_val());
        assert!(matches!(
            verify_membership::<TC>(root_hash, &proof),
            Err(VerificationError::MembershipProof(_))
        ));
    }

    test_config_sync!(test_verify_membership_rejects_wrong_direction);
    fn test_verify_membership_rejects_wrong_direction<TC: Configuration>() {
        // The leaf label starts with a 0 bit, so it must be the left child of the root
        let (root_hash, proof) = single_step_proof::<TC>(NodeLabel::root(), Direction::Right);
        assert!(matches!(
            verify_membership::<TC>(root_hash, &proof),
            Err(VerificationError::MembershipProof(_))
        ));
    }

    test_config_sync!(test_verify_membership_rejects_parent_not_prefix);
    fn test_verify_membership_rejects_parent_not_prefix<TC: Configuration>() {
        // Two-step path from the root whose middle node is not a prefix of the leaf
        // label. The hashes are consistent and the path ends at the root, so only
        // the prefix check rejects it.
        let (label, val, sib) = (leaf_label(), leaf_val(), sibling());
        // "01" is a left child of the root, but the leaf label starts with "00"
        let middle = NodeLabel::new([0x40u8; 32], 2);
        let top_sibling = AzksElement {
            label: NodeLabel::new([0xffu8; 32], 256),
            value: AzksValue([9u8; 32]),
        };
        let middle_val = TC::compute_parent_hash_from_children(
            &val,
            &label.value::<TC>(),
            &sib.value,
            &sib.label.value::<TC>(),
        );
        let root_val = TC::compute_parent_hash_from_children(
            &middle_val,
            &middle.value::<TC>(),
            &top_sibling.value,
            &top_sibling.label.value::<TC>(),
        );
        let proof = MembershipProof {
            label,
            hash_val: val,
            sibling_proofs: vec![
                SiblingProof {
                    label: NodeLabel::root(),
                    siblings: [top_sibling],
                    direction: Direction::Left,
                },
                SiblingProof {
                    label: middle,
                    siblings: [sib],
                    direction: Direction::Left,
                },
            ],
        };
        assert!(matches!(
            verify_membership::<TC>(TC::compute_root_hash_from_val(&root_val), &proof),
            Err(VerificationError::MembershipProof(_))
        ));
    }

    test_config_sync!(test_verify_membership_rejects_path_not_ending_at_root);
    fn test_verify_membership_rejects_path_not_ending_at_root<TC: Configuration>() {
        // A consistent parent which is not the root
        let parent = leaf_label().get_prefix(1);
        let (root_hash, proof) = single_step_proof::<TC>(parent, Direction::Left);
        assert!(matches!(
            verify_membership::<TC>(root_hash, &proof),
            Err(VerificationError::MembershipProof(_))
        ));
    }
}
