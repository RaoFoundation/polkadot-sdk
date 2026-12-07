// This file is part of Substrate.

// Copyright (C) Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: Apache-2.0

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// 	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use crate::{BoundedAuthorityList, Pallet};
#[cfg(feature = "try-runtime")]
use alloc::vec::Vec;
use codec::DecodeAll;
use core::marker::PhantomData;
use frame_support::{
	migrations::VersionedMigration,
	storage,
	traits::{Get, UncheckedOnRuntimeUpgrade},
	weights::Weight,
};
use sp_consensus_grandpa::{AuthorityId, AuthorityList, GrandpaAuthorityId};

const GRANDPA_AUTHORITIES_KEY: &[u8] = b":grandpa_authorities";

/// Decode the historical v4 `:grandpa_authorities` entry using full-consumption `DecodeAll`.
///
/// Decodes the known historical v4 Ed25519 layout first and requires complete lossless conversion
/// of every entry before returning `Some(authorities)`. Returns `None` if the key is missing,
/// empty, malformed, or cannot be losslessly converted into `Id` so production migration never
/// erases a valid authority set.
fn load_authority_list<Id: GrandpaAuthorityId>() -> Option<AuthorityList<Id>> {
	let raw = storage::unhashed::get_raw(GRANDPA_AUTHORITIES_KEY)?;
	if let Ok((_, legacy)) = <(u8, AuthorityList<AuthorityId>)>::decode_all(&mut &raw[..]) {
		let converted = legacy
			.into_iter()
			.map(|(id, w)| Id::from_legacy_ed25519(id).map(|id| (id, w)))
			.collect::<Option<AuthorityList<Id>>>()?;
		return (!converted.is_empty()).then_some(converted)
	}
	if !Id::IS_LEGACY_ED25519 {
		if let Ok((_, list)) = <(u8, AuthorityList<Id>)>::decode_all(&mut &raw[..]) {
			return (!list.is_empty()).then_some(list)
		}
	}
	None
}

/// Actual implementation of [`MigrateV4ToV5`].
pub struct UncheckedMigrateImpl<T>(PhantomData<T>);

impl<T: crate::Config> UncheckedOnRuntimeUpgrade for UncheckedMigrateImpl<T> {
	#[cfg(feature = "try-runtime")]
	fn pre_upgrade() -> Result<Vec<u8>, sp_runtime::TryRuntimeError> {
		use codec::Encode;

		let Some(authorities) = load_authority_list::<T::AuthorityId>() else {
			return Err(
				"Grandpa: Authority list is missing, empty, or cannot convert losslessly!".into(),
			)
		};
		let authority_list_len = authorities.len() as u32;

		if authority_list_len > T::MaxAuthorities::get() {
			return Err(
				"Grandpa: `Config::MaxAuthorities` is smaller than the actual number of authorities.".into()
			)
		}

		Ok(authority_list_len.encode())
	}

	#[cfg(feature = "try-runtime")]
	fn post_upgrade(state: Vec<u8>) -> Result<(), sp_runtime::TryRuntimeError> {
		use codec::Decode;
		let len = u32::decode(&mut &state[..]).unwrap();

		frame_support::ensure!(
			len == crate::Pallet::<T>::grandpa_authorities().len() as u32,
			"Grandpa: pre-migrated and post-migrated list should have the same length"
		);

		frame_support::ensure!(
			storage::unhashed::get_raw(GRANDPA_AUTHORITIES_KEY).is_none(),
			"Old authority list shouldn't exist anymore"
		);

		Ok(())
	}

	fn on_runtime_upgrade() -> Weight {
		let Some(authorities) = load_authority_list::<T::AuthorityId>() else {
			log::error!(
				target: crate::LOG_TARGET,
				"Grandpa v4->v5 migration aborted: `:grandpa_authorities` missing, empty, or not losslessly convertible"
			);
			return T::DbWeight::get().reads(1)
		};

		crate::Authorities::<T>::put(
			&BoundedAuthorityList::<T::MaxAuthorities, T::AuthorityId>::force_from(
				authorities,
				Some("Grandpa: `Config::MaxAuthorities` is smaller than the actual number of authorities.")
			)
		);

		storage::unhashed::kill(GRANDPA_AUTHORITIES_KEY);

		T::DbWeight::get().reads_writes(1, 2)
	}
}

/// Migrate the storage from V4 to V5.
///
/// Switches from `GRANDPA_AUTHORITIES_KEY` to a normal FRAME storage item.
pub type MigrateV4ToV5<T> = VersionedMigration<
	4,
	5,
	UncheckedMigrateImpl<T>,
	Pallet<T>,
	<T as frame_system::Config>::DbWeight,
>;

#[cfg(test)]
mod tests {
	use super::*;
	use crate::mock::{new_test_ext, Test};
	use codec::Encode;
	use sp_core::crypto::ByteArray;

	#[test]
	fn v4_to_v5_preserves_storage_on_corrupted_or_trailing_bytes() {
		new_test_ext(vec![]).execute_with(|| {
			let valid_id = AuthorityId::from_slice(&[7u8; 32]).unwrap();
			let mut corrupted = (0u8, vec![(valid_id, 1u64)]).encode();
			corrupted.push(0xFF); // trailing byte must fail DecodeAll
			storage::unhashed::put_raw(GRANDPA_AUTHORITIES_KEY, &corrupted);

			let _ = UncheckedMigrateImpl::<Test>::on_runtime_upgrade();

			// Must NOT erase `:grandpa_authorities` or overwrite `Authorities` with empty list.
			assert_eq!(storage::unhashed::get_raw(GRANDPA_AUTHORITIES_KEY), Some(corrupted));
			assert!(crate::Authorities::<Test>::get().is_empty());
		});
	}
}
