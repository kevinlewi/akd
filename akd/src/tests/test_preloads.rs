// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

//! Contains the tests for ensuring that preloading of nodes works as intended

use akd_core::configuration::Configuration;

#[cfg(feature = "preload_history")]
use crate::HistoryParams;
use crate::{
    AkdLabel, AkdValue,
    append_only_zks::AzksParallelismConfig,
    directory::Directory,
    ecvrf::HardCodedAkdVRF,
    errors::{AkdError, StorageError},
    storage::{manager::StorageManager, memory::AsyncInMemoryDatabase},
    test_config,
    tests::{MockLocalDatabase, setup_mocked_db},
    tree_node::TreeNodeWithPreviousValue,
};

test_config!(test_publish_op_makes_no_get_requests);
async fn test_publish_op_makes_no_get_requests<TC: Configuration>() -> Result<(), AkdError> {
    let test_db = AsyncInMemoryDatabase::new();

    let mut db = MockLocalDatabase {
        ..Default::default()
    };
    setup_mocked_db(&mut db, &test_db);

    let storage = StorageManager::new_no_cache(db);
    let vrf = HardCodedAkdVRF {};
    let akd = Directory::<TC, _, _>::new(storage, vrf, AzksParallelismConfig::default())
        .await
        .expect("Failed to create directory");

    // Create a set with 2 updates, (label, value) pairs
    // ("hello10", "hello10")
    // ("hello11", "hello11")
    let mut updates = vec![];
    for i in 0..2 {
        updates.push((
            AkdLabel(format!("hello1{i}").as_bytes().to_vec()),
            AkdValue(format!("hello1{i}").as_bytes().to_vec()),
        ));
    }
    // Publish the updates. Now the akd's epoch will be 1.
    akd.publish(updates)
        .await
        .expect("Failed to do initial publish");

    // create a new mock, this time which explodes on any "get" of tree-nodes (shouldn't happen). It is still backed by the same
    // async in-mem db so all previous data should be there
    let mut db2 = MockLocalDatabase {
        ..Default::default()
    };
    // the first matching expectation is used, so this one has to come before the setup
    db2.expect_get::<TreeNodeWithPreviousValue>()
        .returning(|_| Err(StorageError::Other("Boom!".to_string())));
    setup_mocked_db(&mut db2, &test_db);

    let storage = StorageManager::new(db2, None, None, None);
    let vrf = HardCodedAkdVRF {};
    let akd = Directory::<TC, _, _>::new(storage, vrf, AzksParallelismConfig::default())
        .await
        .expect("Failed to create directory");

    // create more updates
    let mut updates = vec![];
    for i in 0..2 {
        updates.push((
            AkdLabel(format!("hello1{i}").as_bytes().to_vec()),
            AkdValue(format!("hello1{}", i + 1).as_bytes().to_vec()),
        ));
    }

    // try to publish again, this time with the "boom" returning from any mocked get-calls
    // on tree nodes
    akd.publish(updates)
        .await
        .expect("Failed to do subsequent publish");

    Ok(())
}

#[cfg(feature = "preload_history")]
test_config!(test_key_history_makes_no_get_requests);
#[cfg(feature = "preload_history")]
async fn test_key_history_makes_no_get_requests<TC: Configuration>() -> Result<(), AkdError> {
    let test_db = AsyncInMemoryDatabase::new();
    let vrf = HardCodedAkdVRF {};
    let config = AzksParallelismConfig::default();
    let storage = StorageManager::new_no_cache(test_db.clone());
    let akd = Directory::<TC, _, _>::new(storage, vrf.clone(), config).await?;

    // label i is updated in epochs 1 to i, so it ends up at version i
    for epoch in 1..=8 {
        let updates = (epoch..=8)
            .map(|i| (AkdLabel(vec![i]), AkdValue(vec![epoch])))
            .collect();
        akd.publish(updates).await?;
    }

    // create a new mock on the same data, this time which explodes on any "get" of tree-nodes
    let mut db = MockLocalDatabase::default();
    db.expect_get::<TreeNodeWithPreviousValue>()
        .returning(|_| Err(StorageError::Other("Boom!".to_string())));
    setup_mocked_db(&mut db, &test_db);
    let storage = StorageManager::new(db, None, None, None);
    let akd = Directory::<TC, _, _>::new(storage.clone(), vrf, config).await?;

    for version in [1, 2, 7] {
        for params in [
            HistoryParams::MostRecent(1),
            HistoryParams::MostRecent(2),
            HistoryParams::Complete,
        ] {
            storage.flush_cache().await;
            akd.key_history(&AkdLabel(vec![version]), params).await?;
        }
    }

    Ok(())
}
