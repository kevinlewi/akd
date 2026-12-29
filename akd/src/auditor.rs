// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

//! Code for an auditor of a authenticated key directory

use akd_core::AzksElement;
use akd_core::configuration::Configuration;

use crate::AzksValue;
use crate::{
    AppendOnlyProof, Digest, LEAF_LEN, NodeLabel, PrefixOrdering, SingleAppendOnlyProof,
    errors::{AkdError, AuditorError, AzksError},
};

/// Verifies an audit proof, given start and end hashes for a merkle patricia tree.
///
/// This works without an async runtime. It is processor-bound and never yields, so callers
/// should offload large audits from a busy runtime, for example to a blocking thread.
#[cfg_attr(feature = "tracing_instrument", tracing::instrument(skip_all))]
pub async fn audit_verify<TC: Configuration>(
    hashes: Vec<Digest>,
    proof: AppendOnlyProof,
) -> Result<(), AkdError> {
    if proof.epochs.len() + 1 != hashes.len() {
        return Err(AkdError::AuditErr(AuditorError::VerifyAuditProof(format!(
            "The proof has a different number of epochs than needed for hashes. 
            The number of hashes you provide should be one more than the number of epochs! 
            Number of epochs = {}, number of hashes = {}",
            proof.epochs.len(),
            hashes.len()
        ))));
    }
    if proof.epochs.len() != proof.proofs.len() {
        return Err(AkdError::AuditErr(AuditorError::VerifyAuditProof(format!(
            "The proof has {} epochs and {} proofs. These should be equal!",
            proof.epochs.len(),
            proof.proofs.len()
        ))));
    }
    for i in 0..hashes.len() - 1 {
        let start_hash = hashes[i];
        let end_hash = hashes[i + 1];
        verify_consecutive_append_only::<TC>(
            &proof.proofs[i],
            start_hash,
            end_hash,
            proof.epochs[i] + 1,
        )
        .await?;
    }
    Ok(())
}

/// Helper for audit, verifies an append-only proof.
///
/// This function first computes the root hash of the tree over the unchanged nodes from the proof,
/// then it verifies the start hash against it.
/// Next, it computes the root hash of the tree over the unchanged nodes and inserted nodes,
/// and verifies the end hash against it.
#[cfg_attr(feature = "tracing_instrument", tracing::instrument(skip_all))]
pub async fn verify_consecutive_append_only<TC: Configuration>(
    proof: &SingleAppendOnlyProof,
    start_hash: Digest,
    end_hash: Digest,
    end_epoch: u64,
) -> Result<(), AkdError> {
    verify_append_only_hash::<TC>(proof.unchanged_nodes.clone(), start_hash)?;

    let mut unchanged_with_inserted_nodes = proof.unchanged_nodes.clone();
    unchanged_with_inserted_nodes.extend(proof.inserted.iter().map(|x| {
        let mut y = *x;
        y.value = AzksValue(TC::hash_leaf_with_commitment(x.value, end_epoch).0);
        y
    }));

    verify_append_only_hash::<TC>(unchanged_with_inserted_nodes, end_hash)?;
    Ok(())
}

/// This function verifies the root hash of the tree over a set of nodes against an expected hash.
/// The nodes determine a single tree, provided that no label is a prefix of another.
fn verify_append_only_hash<TC: Configuration>(
    mut nodes: Vec<AzksElement>,
    expected_hash: Digest,
) -> Result<(), AkdError> {
    // Not the order of `NodeLabel`, which compares lengths first
    nodes.sort_unstable_by_key(|node| node.label.label_val);

    let bad_length = nodes
        .iter()
        .find(|node| !(1..=LEAF_LEN).contains(&node.label.label_len));
    // All labels that start with a prefix sort next to each other, with the prefix itself among
    // them, whatever bits it has beyond its length. So a prefix always clashes with a neighbor.
    let clash = nodes.windows(2).find(|pair| {
        let (a, b) = (pair[0].label, pair[1].label);
        common_prefix_len(a, b) >= a.label_len.min(b.label_len)
    });
    if let Some(node) = bad_length.or(clash.map(|pair| &pair[0])) {
        return Err(AkdError::AzksErr(AzksError::BatchInsertDroppedNode(
            format!(
                "label {} is empty, too long or overlaps with another label",
                node.label
            ),
        )));
    }

    let root_value = if nodes.is_empty() {
        TC::empty_root_value()
    } else {
        compute_node_value::<TC>(NodeLabel::root(), &nodes)
    };
    let computed_hash = TC::compute_root_hash_from_val(&root_value);
    if computed_hash != expected_hash {
        return Err(AkdError::AzksErr(AzksError::VerifyAppendOnlyProof(
            format!(
                "Expected hash {} does not match computed root hash {}",
                hex::encode(expected_hash),
                hex::encode(computed_hash)
            ),
        )));
    }
    Ok(())
}

/// Computes the value of the node with the given label from the nodes beneath it, which must be
/// sorted and have labels that are not prefixes of one another. Labels grow with each call, which
/// limits the recursion to 256 levels.
fn compute_node_value<TC: Configuration>(label: NodeLabel, nodes: &[AzksElement]) -> AzksValue {
    let split = nodes
        .partition_point(|node| label.get_prefix_ordering(node.label) == PrefixOrdering::WithZero);
    let [left, right] = [&nodes[..split], &nodes[split..]].map(|child| match child {
        [] => AzksElement {
            label: TC::empty_label(),
            value: TC::empty_node_hash(),
        },
        [node] => *node,
        [first, .., last] => {
            let len = common_prefix_len(first.label, last.label);
            let label = first.label.get_prefix(len);
            AzksElement {
                label,
                value: compute_node_value::<TC>(label, child),
            }
        }
    });
    TC::compute_parent_hash_from_children(
        &left.value,
        &left.label.value::<TC>(),
        &right.value,
        &right.label.value::<TC>(),
    )
}

/// Returns the number of leading bits that the values of two labels have in common. Unlike
/// [NodeLabel::get_longest_common_prefix], this doesn't treat the empty label specially, which
/// could make [compute_node_value] endless if a configuration's empty label isn't zero-length.
fn common_prefix_len(a: NodeLabel, b: NodeLabel) -> u32 {
    let mut len = 0;
    for (a, b) in a.label_val.iter().zip(&b.label_val) {
        len += (a ^ b).leading_zeros();
        if a != b {
            break;
        }
    }
    len
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::append_only_zks::{Azks, AzksParallelismConfig, InsertMode};
    use crate::client::verify_membership_for_tests_only;
    use crate::storage::{manager::StorageManager, memory::AsyncInMemoryDatabase};
    use crate::test_config;
    use crate::{
        AzksValue, Direction, MembershipProof, NodeLabel, SiblingProof, SingleAppendOnlyProof,
    };
    use crate::{ExampleLabel, ExperimentalConfiguration, WhatsAppV1Configuration};
    use akd_core::test_config_sync;
    use futures::executor::block_on;
    use proptest::prelude::*;

    // Regression test for the auditor append-only bypass: when an unchanged
    // interior node's label is a strict prefix of an inserted leaf's label,
    // `partition` used to silently drop the unchanged node, letting a malicious
    // server rewrite a label's value (`val1` -> `val2`) while still producing a
    // valid append-only proof. `audit_verify` must now reject the transition.
    test_config!(test_auditor_rejects_prefix_collision_value_rewrite);
    #[allow(non_snake_case)]
    async fn test_auditor_rejects_prefix_collision_value_rewrite<TC: Configuration>()
    -> Result<(), AkdError> {
        const AUDIT_EPOCH: u64 = 2;
        const START_EPOCH: u64 = AUDIT_EPOCH - 1;

        // `shell_label` (1 bit) is a strict prefix of `label` (256 bits). This
        // is what triggers the drop in `partition` when both are inserted.
        let shell_label = NodeLabel::new([0u8; 32], 1);
        let label = NodeLabel::new([0u8; 32], 256);

        let empty_child = AzksElement {
            label: TC::empty_label(),
            value: TC::empty_node_hash(),
        };
        // Value of a node whose only (left) child is `(child_label, child_val)`.
        let parent_hash = |child_label: NodeLabel, child_val: AzksValue| {
            TC::compute_parent_hash_from_children(
                &child_val,
                &child_label.value::<TC>(),
                &empty_child.value,
                &empty_child.label.value::<TC>(),
            )
        };

        let val1 = AzksValue(TC::hash(b"val1"));
        let val2 = AzksValue(TC::hash(b"val2"));
        // The auditor re-commits leaves with their corresponding epoch.
        let leaf_val1 = AzksValue(TC::hash_leaf_with_commitment(val1, START_EPOCH).0);
        let leaf_val2 = AzksValue(TC::hash_leaf_with_commitment(val2, AUDIT_EPOCH).0);

        // root ->[left] Leaf(shell_label, shell_val), where shell_val commits to
        // the subtree Interior(shell_label) ->[left] Leaf(label, val1).
        let shell_val = parent_hash(label, leaf_val1);
        let root_hash1 = TC::compute_root_hash_from_val(&parent_hash(shell_label, shell_val));
        // root ->[left] Interior(shell_label) ->[left] Leaf(label, val2).
        let root_hash2 = TC::compute_root_hash_from_val(&parent_hash(
            shell_label,
            parent_hash(label, leaf_val2),
        ));

        let update_proof = SingleAppendOnlyProof {
            unchanged_nodes: vec![AzksElement {
                label: shell_label,
                value: shell_val,
            }],
            inserted: vec![AzksElement { label, value: val2 }],
        };

        // Sanity: the two membership proofs genuinely disagree on `label`'s
        // value, so accepting this transition would break append-only-ness.
        let sibling_path = vec![
            SiblingProof {
                label: NodeLabel::root(),
                siblings: [empty_child],
                direction: Direction::Left,
            },
            SiblingProof {
                label: shell_label,
                siblings: [empty_child],
                direction: Direction::Left,
            },
        ];
        let membership = |hash_val| MembershipProof {
            label,
            hash_val,
            sibling_proofs: sibling_path.clone(),
        };
        verify_membership_for_tests_only::<TC>(root_hash1, &membership(leaf_val1)).unwrap();
        verify_membership_for_tests_only::<TC>(root_hash2, &membership(leaf_val2)).unwrap();
        assert_ne!(leaf_val1, leaf_val2);

        // The core assertion: the auditor must reject the crafted transition.
        let result = audit_verify::<TC>(
            vec![root_hash1, root_hash2],
            AppendOnlyProof {
                proofs: vec![update_proof],
                epochs: vec![START_EPOCH],
            },
        )
        .await;
        assert!(
            matches!(
                result,
                Err(AkdError::AzksErr(AzksError::BatchInsertDroppedNode(_)))
            ),
            "auditor must reject the value-rewrite transition, got {result:?}"
        );

        Ok(())
    }

    // Unlike `test_config`, this doesn't provide a Tokio runtime.
    test_config_sync!(test_audit_verify_without_runtime);
    fn test_audit_verify_without_runtime<TC: Configuration>() {
        let (hashes, proof) = block_on(async {
            let db = StorageManager::new_no_cache(AsyncInMemoryDatabase::new());
            let config = AzksParallelismConfig::disabled();
            let mut azks = Azks::new::<TC, _>(&db).await?;
            let mut hashes = vec![];
            for epoch in 1..=3 {
                let leaves = (0..20)
                    .map(|i| AzksElement {
                        label: NodeLabel::new(TC::hash(&[epoch, i]), LEAF_LEN),
                        value: AzksValue(TC::hash(&[i])),
                    })
                    .collect();
                azks.batch_insert_nodes::<TC, _>(&db, leaves, InsertMode::Directory, config)
                    .await?;
                hashes.push(azks.get_root_hash::<TC, _>(&db).await?);
            }
            let proof = azks
                .get_append_only_proof::<TC, _>(&db, 1, 3, config)
                .await?;
            Ok::<_, AkdError>((hashes, proof))
        })
        .unwrap();
        let verify = |hashes| block_on(audit_verify::<TC>(hashes, proof.clone()));
        assert_eq!(verify(hashes.clone()), Ok(()));

        for i in 0..hashes.len() {
            let mut wrong_hashes = hashes.clone();
            wrong_hashes[i][0] ^= 1;
            assert!(verify(wrong_hashes).is_err());
        }
    }

    // An AZKS with the same nodes must have the same root hash, or reject the nodes too.
    fn assert_matches_azks<TC: Configuration>(nodes: Vec<AzksElement>) {
        let azks_root_hash = block_on(async {
            let db = StorageManager::new_no_cache(
                AsyncInMemoryDatabase::new_with_remove_child_nodes_on_insertion(),
            );
            let config = AzksParallelismConfig::disabled();
            let mut azks = Azks::new::<TC, _>(&db).await?;
            azks.batch_insert_nodes::<TC, _>(&db, nodes.clone(), InsertMode::Auditor, config)
                .await?;
            azks.get_root_hash::<TC, _>(&db).await
        });
        match azks_root_hash {
            Ok(root_hash) => {
                assert_eq!(verify_append_only_hash::<TC>(nodes, root_hash), Ok(()));
            }
            Err(AkdError::AzksErr(AzksError::BatchInsertDroppedNode(_))) => assert!(matches!(
                verify_append_only_hash::<TC>(nodes, Digest::default()),
                Err(AkdError::AzksErr(AzksError::BatchInsertDroppedNode(_)))
            )),
            Err(error) => panic!("{error}"),
        }
    }

    // A node whose label starts with up to 31 bytes of zeros or ones and continues at random, also
    // beyond its length.
    fn arbitrary_node() -> impl Strategy<Value = AzksElement> {
        (0..32usize, any::<bool>(), any::<[u8; 32]>()).prop_flat_map(|(shared, ones, random)| {
            let mut label_val = random;
            label_val[..shared].fill(if ones { 0xff } else { 0 });
            (8 * shared as u32 + 1..=LEAF_LEN).prop_map(move |label_len| AzksElement {
                label: NodeLabel::new(label_val, label_len),
                value: AzksValue(random),
            })
        })
    }

    proptest! {
        #[test]
        fn test_root_hash_matches_azks(nodes in prop::collection::vec(arbitrary_node(), 0..32)) {
            assert_matches_azks::<WhatsAppV1Configuration>(nodes.clone());
            assert_matches_azks::<ExperimentalConfiguration<ExampleLabel>>(nodes);
        }
    }

    test_config_sync!(test_root_hash_edge_cases);
    fn test_root_hash_edge_cases<TC: Configuration>() {
        let node = |label_val, label_len| AzksElement {
            label: NodeLabel::new(label_val, label_len),
            value: AzksValue(TC::hash(b"value")),
        };
        assert_matches_azks::<TC>(vec![]);
        assert_matches_azks::<TC>(vec![node([0; 32], 0)]);
        assert_matches_azks::<TC>(vec![node([0; 32], 256); 2]);
        // The bits beyond the prefix's length sort it after a third label.
        assert_matches_azks::<TC>(vec![
            node([0; 32], 256),
            node([0x40; 32], 256),
            node([0x7f; 32], 1),
        ]);

        // An AZKS can accept this label, although it is longer than a leaf's.
        let result = verify_append_only_hash::<TC>(vec![node([0; 32], 257)], Digest::default());
        assert!(matches!(
            result,
            Err(AkdError::AzksErr(AzksError::BatchInsertDroppedNode(_)))
        ));

        // The deepest possible tree must not overflow the stack. It has the all-zero label, and one
        // label for each bit at which another can part from it.
        let mut deepest = vec![node([0; 32], LEAF_LEN)];
        for i in 0..LEAF_LEN {
            let mut label_val = [0; 32];
            label_val[i as usize / 8] = 0x80 >> (i % 8);
            deepest.push(node(label_val, i + 1));
        }
        let result = verify_append_only_hash::<TC>(deepest, Digest::default());
        assert!(matches!(
            result,
            Err(AkdError::AzksErr(AzksError::VerifyAppendOnlyProof(_)))
        ));
    }
}
