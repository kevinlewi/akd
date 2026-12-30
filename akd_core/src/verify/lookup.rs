// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

//! Verification of lookup proofs

use super::VerificationError;
use super::base::{verify_existence, verify_existence_with_val, verify_nonexistence};

use crate::configuration::Configuration;
use crate::hash::Digest;
use crate::{AkdLabel, LookupProof, VerifyResult, VersionFreshness};

/// Verifies a lookup with respect to the root_hash
///
/// For checking a label's current value, history proofs are recommended instead:
/// `Directory::key_history` (in the `akd` crate) and [`key_history_verify`](super::key_history_verify),
/// both with [`HistoryParams::MostRecent(1)`](super::history::HistoryParams::MostRecent).
pub fn lookup_verify<TC: Configuration>(
    vrf_public_key: &[u8],
    root_hash: Digest,
    current_epoch: u64,
    akd_label: AkdLabel,
    proof: LookupProof,
) -> Result<VerifyResult, VerificationError> {
    if proof.version > current_epoch {
        return Err(VerificationError::LookupProof(alloc::format!(
            "Proof version {} is greater than current epoch {}",
            proof.version,
            current_epoch
        )));
    }

    // Versions start at 1 and increase by at most 1 per epoch, so a version can
    // never exceed the epoch in which it was inserted. Note that proof.epoch is
    // bound via the leaf's value commitment below.
    if proof.version > proof.epoch {
        return Err(VerificationError::LookupProof(alloc::format!(
            "Proof version {} exceeds its epoch {}",
            proof.version,
            proof.epoch
        )));
    }

    // A leaf cannot have been inserted after the current epoch.
    if proof.epoch > current_epoch {
        return Err(VerificationError::LookupProof(alloc::format!(
            "Proof epoch {} exceeds the current epoch {}",
            proof.epoch,
            current_epoch
        )));
    }

    verify_existence_with_val::<TC>(
        vrf_public_key,
        root_hash,
        &akd_label,
        &proof.value,
        proof.epoch,
        &proof.commitment_nonce,
        VersionFreshness::Fresh,
        proof.version,
        &proof.existence_vrf_proof,
        &proof.existence_proof,
    )?;

    // The marker is the largest power of two that is at most the version. Versions start at 1,
    // so a proof for version 0 has none.
    let marker_version = 1
        << proof.version.checked_ilog2().ok_or_else(|| {
            VerificationError::LookupProof(alloc::format!(
                "Proof version {} must be at least 1",
                proof.version
            ))
        })?;
    verify_existence::<TC>(
        vrf_public_key,
        root_hash,
        &akd_label,
        VersionFreshness::Fresh,
        marker_version,
        &proof.marker_vrf_proof,
        &proof.marker_proof,
    )?;

    verify_nonexistence::<TC>(
        vrf_public_key,
        root_hash,
        &akd_label,
        VersionFreshness::Stale,
        proof.version,
        &proof.freshness_vrf_proof,
        &proof.freshness_proof,
    )?;

    Ok(VerifyResult {
        epoch: proof.epoch,
        version: proof.version,
        value: proof.value,
    })
}
