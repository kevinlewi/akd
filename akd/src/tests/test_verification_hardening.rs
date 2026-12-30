// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

//! Tests for client-side verification of malformed proofs: membership proof
//! paths, and proofs whose leaf epoch exceeds the current epoch.

use akd_core::{
    AzksElement, AzksValue, Direction, HistoryProof, MembershipProof, NodeLabel, UpdateProof,
    VersionFreshness,
    configuration::Configuration,
    ecvrf::VRFKeyStorage,
    verify::{
        VerificationError, verify_membership_for_tests_only, verify_nonmembership_for_tests_only,
    },
};

use crate::{
    AkdLabel, AkdValue, Azks, HistoryParams, HistoryVerificationParams,
    append_only_zks::{AzksParallelismConfig, DEFAULT_AZKS_KEY, InsertMode},
    client::{key_history_verify, lookup_verify},
    directory::Directory,
    ecvrf::HardCodedAkdVRF,
    errors::AkdError,
    storage::{
        manager::StorageManager,
        memory::AsyncInMemoryDatabase,
        types::{DbRecord, ValueState},
    },
    test_config,
};

type TestDirectory<TC> = Directory<TC, AsyncInMemoryDatabase, HardCodedAkdVRF>;

/// Substring of the errors returned by the leaf-epoch-to-current-epoch bound
const CURRENT_EPOCH_BOUND_ERROR: &str = "exceeds the current epoch";

async fn new_directory<TC: Configuration>()
-> Result<(StorageManager<AsyncInMemoryDatabase>, TestDirectory<TC>), AkdError> {
    let storage = StorageManager::new_no_cache(AsyncInMemoryDatabase::new());
    let akd = TestDirectory::<TC>::new(
        storage.clone(),
        HardCodedAkdVRF {},
        AzksParallelismConfig::default(),
    )
    .await?;
    Ok((storage, akd))
}

async fn publish_other_until<TC: Configuration>(
    akd: &TestDirectory<TC>,
    target_epoch: u64,
) -> Result<(), AkdError> {
    loop {
        let epoch = akd.get_epoch_hash().await?.epoch();
        if epoch >= target_epoch {
            assert_eq!(epoch, target_epoch);
            return Ok(());
        }
        akd.publish(vec![(
            AkdLabel::from("other"),
            AkdValue(format!("other_{}", epoch + 1).into_bytes()),
        )])
        .await?;
    }
}

async fn publish_other_until_and_hash<TC: Configuration>(
    akd: &TestDirectory<TC>,
    target_epoch: u64,
) -> Result<crate::EpochHash, AkdError> {
    publish_other_until(akd, target_epoch).await?;
    akd.get_epoch_hash().await
}

async fn load_azks(storage: &StorageManager<AsyncInMemoryDatabase>) -> Result<Azks, AkdError> {
    match storage.get::<Azks>(&DEFAULT_AZKS_KEY).await? {
        DbRecord::Azks(azks) => Ok(azks),
        _ => panic!("Expected an Azks record"),
    }
}

/// Directly inserts leaves into the tree in a new epoch, bypassing the
/// directory's bookkeeping, and returns that epoch.
async fn raw_insert<TC: Configuration>(
    storage: &StorageManager<AsyncInMemoryDatabase>,
    elements: Vec<AzksElement>,
) -> Result<u64, AkdError> {
    let mut azks = load_azks(storage).await?;
    azks.batch_insert_nodes::<TC, _>(
        storage,
        elements,
        InsertMode::Directory,
        AzksParallelismConfig::default(),
    )
    .await?;
    let epoch = azks.get_latest_epoch();
    storage.batch_set(vec![DbRecord::Azks(azks)]).await?;
    Ok(epoch)
}

/// Folds an honest membership proof up to the root, returning the root node's value
fn root_val_from_proof<TC: Configuration>(proof: &MembershipProof) -> AzksValue {
    let mut curr_val = proof.hash_val;
    let mut curr_label = proof.label;
    for sibling_proof in proof.sibling_proofs.iter().rev() {
        let sibling = sibling_proof.siblings[0];
        curr_val = match sibling_proof.direction {
            Direction::Left => TC::compute_parent_hash_from_children(
                &curr_val,
                &curr_label.value::<TC>(),
                &sibling.value,
                &sibling.label.value::<TC>(),
            ),
            Direction::Right => TC::compute_parent_hash_from_children(
                &sibling.value,
                &sibling.label.value::<TC>(),
                &curr_val,
                &curr_label.value::<TC>(),
            ),
        };
        curr_label = sibling_proof.label;
    }
    curr_val
}

fn is_current_epoch_bound_error(err: &VerificationError) -> bool {
    matches!(
        err,
        VerificationError::HistoryProof(msg) | VerificationError::LookupProof(msg)
            if msg.contains(CURRENT_EPOCH_BOUND_ERROR)
    )
}

async fn vrf_proof_bytes<TC: Configuration>(
    vrf: &HardCodedAkdVRF,
    label: &AkdLabel,
    freshness: VersionFreshness,
    version: u64,
) -> Result<Vec<u8>, AkdError> {
    Ok(vrf
        .get_label_proof::<TC>(label, freshness, version)
        .await?
        .to_bytes()
        .to_vec())
}

// Honestly generated proofs must verify for trees of various shapes, including
// a root with a single child, membership of the root itself, and non-membership
// proofs whose longest prefix is the root.
test_config!(test_honest_proofs_verify_for_small_trees);
async fn test_honest_proofs_verify_for_small_trees<TC: Configuration>() -> Result<(), AkdError> {
    for num_labels in [1usize, 2, 3, 16] {
        let (storage, akd) = new_directory::<TC>().await?;
        let vrf = HardCodedAkdVRF {};
        let vrf_pk = akd.get_public_key().await?;
        let labels: Vec<AkdLabel> = (0..num_labels)
            .map(|i| AkdLabel(format!("user_{i}").into_bytes()))
            .collect();
        let epoch_hash = akd
            .publish(
                labels
                    .iter()
                    .map(|label| (label.clone(), AkdValue::from("value")))
                    .collect(),
            )
            .await?;
        let azks = load_azks(&storage).await?;

        for label in &labels {
            let node_label = vrf
                .get_node_label::<TC>(label, VersionFreshness::Fresh, 1)
                .await?;
            let proof = azks
                .get_membership_proof::<TC, _>(&storage, node_label)
                .await?;
            if num_labels == 1 {
                // The only leaf hangs directly off the root, whose other child is empty
                assert_eq!(1, proof.sibling_proofs.len());
                assert_eq!(NodeLabel::root(), proof.sibling_proofs[0].label);
                assert_eq!(TC::empty_label(), proof.sibling_proofs[0].siblings[0].label);
            }
            verify_membership_for_tests_only::<TC>(epoch_hash.hash(), &proof)?;

            let (lookup, lookup_epoch_hash) = akd.lookup(label.clone()).await?;
            lookup_verify::<TC>(
                vrf_pk.as_bytes(),
                lookup_epoch_hash.hash(),
                lookup_epoch_hash.epoch(),
                label.clone(),
                lookup,
            )?;
            for history_params in [HistoryParams::Complete, HistoryParams::MostRecent(1)] {
                let (history, history_epoch_hash) = akd.key_history(label, history_params).await?;
                key_history_verify::<TC>(
                    vrf_pk.as_bytes(),
                    history_epoch_hash.hash(),
                    history_epoch_hash.epoch(),
                    label.clone(),
                    history,
                    HistoryVerificationParams::Default { history_params },
                )?;
            }
        }

        let root_proof = azks
            .get_membership_proof::<TC, _>(&storage, NodeLabel::root())
            .await?;
        assert_eq!(NodeLabel::root(), root_proof.label);
        assert!(root_proof.sibling_proofs.is_empty());
        verify_membership_for_tests_only::<TC>(epoch_hash.hash(), &root_proof)?;

        let mut saw_root_longest_prefix = false;
        for i in 0..16 {
            let absent = vrf
                .get_node_label::<TC>(
                    &AkdLabel(format!("absent_{i}").into_bytes()),
                    VersionFreshness::Fresh,
                    1,
                )
                .await?;
            let proof = azks
                .get_non_membership_proof::<TC, _>(&storage, absent)
                .await?;
            saw_root_longest_prefix |= proof.longest_prefix == NodeLabel::root();
            verify_nonmembership_for_tests_only::<TC>(epoch_hash.hash(), &proof)?;
        }
        if num_labels == 1 {
            assert!(saw_root_longest_prefix);
        }
    }
    Ok(())
}

// Membership proofs whose path does not reach the root are rejected.
test_config!(test_membership_proof_must_reach_root);
async fn test_membership_proof_must_reach_root<TC: Configuration>() -> Result<(), AkdError> {
    let (storage, akd) = new_directory::<TC>().await?;
    let vrf = HardCodedAkdVRF {};
    let alice = AkdLabel::from("alice");
    akd.publish(vec![(alice.clone(), AkdValue::from("a1"))])
        .await?;
    let epoch_hash = publish_other_until_and_hash(&akd, 3).await?;

    let azks = load_azks(&storage).await?;
    let alice_label = vrf
        .get_node_label::<TC>(&alice, VersionFreshness::Fresh, 1)
        .await?;
    let honest = azks
        .get_membership_proof::<TC, _>(&storage, alice_label)
        .await?;
    let root_val = root_val_from_proof::<TC>(&honest);

    let absent_label = vrf
        .get_node_label::<TC>(&alice, VersionFreshness::Fresh, 2)
        .await?;
    for label in [alice_label, absent_label] {
        let unbound = MembershipProof {
            label,
            hash_val: root_val,
            sibling_proofs: vec![],
        };
        let err = verify_membership_for_tests_only::<TC>(epoch_hash.hash(), &unbound)
            .expect_err("Membership proof that does not reach the root should not verify");
        assert!(
            matches!(err, VerificationError::MembershipProof(_)),
            "Unexpected error: {err}"
        );
    }

    // The same proof for the root label is a valid membership proof of the root
    let root_proof = MembershipProof {
        label: NodeLabel::root(),
        hash_val: root_val,
        sibling_proofs: vec![],
    };
    verify_membership_for_tests_only::<TC>(epoch_hash.hash(), &root_proof)?;
    Ok(())
}

// A marker proof that doesn't bind its label to the tree is rejected by both
// lookup and MostRecent(1) history verification.
test_config!(test_unbound_marker_proof_rejected);
async fn test_unbound_marker_proof_rejected<TC: Configuration>() -> Result<(), AkdError> {
    // Version 4 is the lookup marker for version 5, and a past marker in its history
    const MISSING_VERSION: u64 = 4;
    const SERVED_VERSION: u64 = 5;

    let (storage, akd) = new_directory::<TC>().await?;
    let vrf = HardCodedAkdVRF {};
    let vrf_pk = akd.get_public_key().await?;
    let alice = AkdLabel::from("alice");

    for version in 1..MISSING_VERSION {
        akd.publish(vec![(
            alice.clone(),
            AkdValue(format!("alice_{version}").into_bytes()),
        )])
        .await?;
    }
    publish_other_until(&akd, MISSING_VERSION).await?;

    let commitment_key = TC::hash(&vrf.retrieve().await?);
    let value = AkdValue::from("value_5");
    let served_label = vrf
        .get_node_label::<TC>(&alice, VersionFreshness::Fresh, SERVED_VERSION)
        .await?;
    let stale_label = vrf
        .get_node_label::<TC>(&alice, VersionFreshness::Stale, MISSING_VERSION)
        .await?;
    let served_epoch = raw_insert::<TC>(
        &storage,
        vec![
            AzksElement {
                label: served_label,
                value: TC::compute_fresh_azks_value(
                    &commitment_key,
                    &served_label,
                    SERVED_VERSION,
                    &value,
                ),
            },
            AzksElement {
                label: stale_label,
                value: TC::stale_azks_value(),
            },
        ],
    )
    .await?;
    let epoch_hash = publish_other_until_and_hash(&akd, served_epoch + 1).await?;
    let azks = load_azks(&storage).await?;

    // The marker for the served version really is absent from the tree
    let missing_label = vrf
        .get_node_label::<TC>(&alice, VersionFreshness::Fresh, MISSING_VERSION)
        .await?;
    let non_membership = azks
        .get_non_membership_proof::<TC, _>(&storage, missing_label)
        .await?;
    verify_nonmembership_for_tests_only::<TC>(epoch_hash.hash(), &non_membership)?;

    storage
        .batch_set(vec![DbRecord::ValueState(ValueState {
            value: value.clone(),
            version: SERVED_VERSION,
            label: served_label,
            epoch: served_epoch,
            username: alice.clone(),
        })])
        .await?;
    let (mut lookup, lookup_epoch_hash) = akd.lookup(alice.clone()).await?;
    assert_eq!(epoch_hash.hash(), lookup_epoch_hash.hash());
    assert_eq!(SERVED_VERSION, lookup.version);

    let root_val = root_val_from_proof::<TC>(&lookup.existence_proof);
    let unbound_marker = MembershipProof {
        label: missing_label,
        hash_val: root_val,
        sibling_proofs: vec![],
    };

    lookup.marker_proof = unbound_marker.clone();
    let err = lookup_verify::<TC>(
        vrf_pk.as_bytes(),
        epoch_hash.hash(),
        epoch_hash.epoch(),
        alice.clone(),
        lookup.clone(),
    )
    .expect_err("Lookup with an unbound marker proof should not verify");
    assert!(
        matches!(err, VerificationError::MembershipProof(_)),
        "Unexpected error: {err}"
    );

    let (past_markers, future_markers) =
        akd_core::utils::get_marker_versions(SERVED_VERSION, SERVED_VERSION, epoch_hash.epoch());
    assert!(past_markers.contains(&MISSING_VERSION));

    let mut past_marker_vrf_proofs = vec![];
    let mut existence_of_past_marker_proofs = vec![];
    for version in &past_markers {
        past_marker_vrf_proofs
            .push(vrf_proof_bytes::<TC>(&vrf, &alice, VersionFreshness::Fresh, *version).await?);
        existence_of_past_marker_proofs.push(if *version == MISSING_VERSION {
            unbound_marker.clone()
        } else {
            let label = vrf
                .get_node_label::<TC>(&alice, VersionFreshness::Fresh, *version)
                .await?;
            azks.get_membership_proof::<TC, _>(&storage, label).await?
        });
    }
    let mut future_marker_vrf_proofs = vec![];
    let mut non_existence_of_future_marker_proofs = vec![];
    for version in &future_markers {
        future_marker_vrf_proofs
            .push(vrf_proof_bytes::<TC>(&vrf, &alice, VersionFreshness::Fresh, *version).await?);
        let label = vrf
            .get_node_label::<TC>(&alice, VersionFreshness::Fresh, *version)
            .await?;
        non_existence_of_future_marker_proofs.push(
            azks.get_non_membership_proof::<TC, _>(&storage, label)
                .await?,
        );
    }

    let history = HistoryProof {
        update_proofs: vec![UpdateProof {
            epoch: served_epoch,
            value,
            version: SERVED_VERSION,
            existence_vrf_proof: lookup.existence_vrf_proof,
            existence_proof: lookup.existence_proof,
            previous_version_vrf_proof: Some(
                vrf_proof_bytes::<TC>(&vrf, &alice, VersionFreshness::Stale, MISSING_VERSION)
                    .await?,
            ),
            previous_version_proof: Some(
                azks.get_membership_proof::<TC, _>(&storage, stale_label)
                    .await?,
            ),
            commitment_nonce: lookup.commitment_nonce,
        }],
        past_marker_vrf_proofs,
        existence_of_past_marker_proofs,
        future_marker_vrf_proofs,
        non_existence_of_future_marker_proofs,
    };
    let err = key_history_verify::<TC>(
        vrf_pk.as_bytes(),
        epoch_hash.hash(),
        epoch_hash.epoch(),
        alice,
        history,
        HistoryVerificationParams::Default {
            history_params: HistoryParams::MostRecent(1),
        },
    )
    .expect_err("History with an unbound marker proof should not verify");
    assert!(
        matches!(err, VerificationError::MembershipProof(_)),
        "Unexpected error: {err}"
    );

    Ok(())
}

// Proofs whose leaf epoch is later than the current epoch supplied by the
// caller must be rejected, while the same proofs verify at their own epoch.
test_config!(test_leaf_epoch_after_current_epoch_rejected);
async fn test_leaf_epoch_after_current_epoch_rejected<TC: Configuration>() -> Result<(), AkdError> {
    let (_, akd) = new_directory::<TC>().await?;
    let vrf_pk = akd.get_public_key().await?;
    let alice = AkdLabel::from("alice");
    publish_other_until(&akd, 2).await?;
    let epoch_hash = akd
        .publish(vec![(alice.clone(), AkdValue::from("a1"))])
        .await?;
    assert_eq!(3, epoch_hash.epoch());
    let stale_epoch = epoch_hash.epoch() - 1;

    let (lookup, _) = akd.lookup(alice.clone()).await?;
    assert_eq!(epoch_hash.epoch(), lookup.epoch);
    lookup_verify::<TC>(
        vrf_pk.as_bytes(),
        epoch_hash.hash(),
        epoch_hash.epoch(),
        alice.clone(),
        lookup.clone(),
    )?;
    let err = lookup_verify::<TC>(
        vrf_pk.as_bytes(),
        epoch_hash.hash(),
        stale_epoch,
        alice.clone(),
        lookup,
    )
    .expect_err("Lookup with a leaf epoch after the current epoch should not verify");
    assert!(
        is_current_epoch_bound_error(&err),
        "Unexpected error: {err}"
    );

    let params = HistoryVerificationParams::Default {
        history_params: HistoryParams::MostRecent(1),
    };
    let (history, _) = akd
        .key_history(&alice, HistoryParams::MostRecent(1))
        .await?;
    key_history_verify::<TC>(
        vrf_pk.as_bytes(),
        epoch_hash.hash(),
        epoch_hash.epoch(),
        alice.clone(),
        history.clone(),
        params,
    )?;
    let err = key_history_verify::<TC>(
        vrf_pk.as_bytes(),
        epoch_hash.hash(),
        stale_epoch,
        alice,
        history,
        params,
    )
    .expect_err("History with a leaf epoch after the current epoch should not verify");
    assert!(
        is_current_epoch_bound_error(&err),
        "Unexpected error: {err}"
    );
    Ok(())
}
