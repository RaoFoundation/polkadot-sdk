// This file is part of Substrate.

// Copyright (C) Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: GPL-3.0-or-later WITH Classpath-exception-2.0

// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.

// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.

// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

use std::{
	collections::{HashMap, HashSet},
	marker::PhantomData,
	sync::Arc,
};

use codec::{Decode, Encode};
use finality_grandpa::{voter_set::VoterSet, Error as GrandpaError};
use sp_blockchain::{Error as ClientError, HeaderBackend};
use sp_consensus_grandpa::{AuthorityId, GrandpaAuthorityId};
use sp_runtime::traits::{Block as BlockT, Header as HeaderT, NumberFor};

use crate::{AuthorityList, Commit, Error};

/// A GRANDPA justification for block finality, it includes a commit message and
/// an ancestry proof including all headers routing all precommit target blocks
/// to the commit target block. Due to the current voting strategy the precommit
/// targets should be the same as the commit target, since honest voters don't
/// vote past authority set change blocks.
///
/// This is meant to be stored in the db and passed around the network to other
/// nodes, and are used by syncing nodes to prove authority set handoffs.
#[derive(Clone, Encode, Decode, PartialEq, Eq, Debug)]
pub struct GrandpaJustification<Block: BlockT, Id: GrandpaAuthorityId = AuthorityId> {
	/// The GRANDPA justification for block finality.
	pub justification:
		sp_consensus_grandpa::GrandpaJustification<Block::Header, Id::GrandpaSignature, Id>,
	_block: PhantomData<Block>,
}

impl<Block: BlockT, Id: GrandpaAuthorityId>
	From<sp_consensus_grandpa::GrandpaJustification<Block::Header, Id::GrandpaSignature, Id>>
	for GrandpaJustification<Block, Id>
{
	fn from(
		justification: sp_consensus_grandpa::GrandpaJustification<
			Block::Header,
			Id::GrandpaSignature,
			Id,
		>,
	) -> Self {
		Self { justification, _block: Default::default() }
	}
}

impl<Block: BlockT, Id: GrandpaAuthorityId>
	Into<sp_consensus_grandpa::GrandpaJustification<Block::Header, Id::GrandpaSignature, Id>>
	for GrandpaJustification<Block, Id>
{
	fn into(
		self,
	) -> sp_consensus_grandpa::GrandpaJustification<Block::Header, Id::GrandpaSignature, Id> {
		self.justification
	}
}

/// Upper bounds on decoded GRANDPA justification vectors to prevent amplification DoS.
const MAX_JUSTIFICATION_PRECOMMITS: usize = 1024;
const MAX_JUSTIFICATION_ANCESTRIES: usize = 4096;
const MAX_JUSTIFICATION_DECODED_BYTES: usize = 4 * 1024 * 1024;

fn decode_bounded_vec<T: Decode>(
	input: &mut &[u8],
	max_items: usize,
	max_bytes: usize,
) -> Result<Vec<T>, codec::Error> {
	let len = codec::Compact::<u32>::decode(input)?.0 as usize;
	if len > max_items || len.saturating_mul(core::mem::size_of::<T>()) > max_bytes {
		return Err("justification vector exceeds bounded limit".into())
	}
	let mut items = Vec::with_capacity(len.min(64));
	for _ in 0..len {
		items.push(T::decode(input)?);
	}
	Ok(items)
}

pub(crate) fn decode_bounded_justification_from_reader<Block: BlockT, TId: GrandpaAuthorityId>(
	input: &mut &[u8],
) -> Result<GrandpaJustification<Block, TId>, codec::Error> {
	let round = u64::decode(input)?;
	let target_hash = Block::Hash::decode(input)?;
	let target_number = NumberFor::<Block>::decode(input)?;
	let precommits: Vec<
		finality_grandpa::SignedPrecommit<
			Block::Hash,
			NumberFor<Block>,
			TId::GrandpaSignature,
			TId,
		>,
	> = decode_bounded_vec(input, MAX_JUSTIFICATION_PRECOMMITS, MAX_JUSTIFICATION_DECODED_BYTES)?;
	let votes_ancestries: Vec<Block::Header> =
		decode_bounded_vec(input, MAX_JUSTIFICATION_ANCESTRIES, MAX_JUSTIFICATION_DECODED_BYTES)?;
	Ok(sp_consensus_grandpa::GrandpaJustification {
		round,
		commit: finality_grandpa::Commit { target_hash, target_number, precommits },
		votes_ancestries,
	}
	.into())
}

fn decode_bounded_justification<Block: BlockT, TId: GrandpaAuthorityId>(
	encoded: &[u8],
) -> Result<GrandpaJustification<Block, TId>, codec::Error> {
	let mut input = encoded;
	let justification = decode_bounded_justification_from_reader::<Block, TId>(&mut input)?;
	if !input.is_empty() {
		return Err("trailing bytes after justification".into())
	}
	Ok(justification)
}

impl<Block: BlockT, Id: GrandpaAuthorityId> GrandpaJustification<Block, Id> {
	/// Convert a legacy untagged Ed25519 justification into `Self` when `Id` supports Ed25519.
	pub(crate) fn from_legacy(
		legacy: GrandpaJustification<Block, AuthorityId>,
	) -> Option<Self> {
		let precommit_count = legacy.justification.commit.precommits.len();
		if precommit_count > MAX_JUSTIFICATION_PRECOMMITS ||
			precommit_count.saturating_mul(core::mem::size_of::<
				finality_grandpa::SignedPrecommit<
					Block::Hash,
					NumberFor<Block>,
					Id::GrandpaSignature,
					Id,
				>,
			>()) > MAX_JUSTIFICATION_DECODED_BYTES
		{
			return None
		}
		let precommits = legacy
			.justification
			.commit
			.precommits
			.into_iter()
			.map(|signed| {
				Some(finality_grandpa::SignedPrecommit {
					precommit: signed.precommit,
					signature: Id::from_legacy_ed25519_sig(signed.signature)?,
					id: Id::from_legacy_ed25519(signed.id)?,
				})
			})
			.collect::<Option<Vec<_>>>()?;

		Some(
			sp_consensus_grandpa::GrandpaJustification {
				round: legacy.justification.round,
				commit: finality_grandpa::Commit {
					target_hash: legacy.justification.commit.target_hash,
					target_number: legacy.justification.commit.target_number,
					precommits,
				},
				votes_ancestries: legacy.justification.votes_ancestries,
			}
			.into(),
		)
	}

	/// Encode in legacy untagged Ed25519 wire format whenever all precommit signers and
	/// signatures convert losslessly to legacy Ed25519, preserving mixed-fleet compatibility.
	pub fn encode_wire(&self) -> Vec<u8> {
		if !Id::IS_LEGACY_ED25519 && !self.justification.commit.precommits.is_empty() {
			let maybe_legacy = self
				.justification
				.commit
				.precommits
				.iter()
				.map(|signed| {
					Some(finality_grandpa::SignedPrecommit {
						precommit: signed.precommit.clone(),
						signature: Id::as_legacy_ed25519_sig(&signed.signature)?,
						id: signed.id.as_legacy_ed25519()?,
					})
				})
				.collect::<Option<Vec<_>>>();
			if let Some(precommits) = maybe_legacy {
				let legacy: GrandpaJustification<Block, AuthorityId> =
					sp_consensus_grandpa::GrandpaJustification {
						round: self.justification.round,
						commit: finality_grandpa::Commit {
							target_hash: self.justification.commit.target_hash,
							target_number: self.justification.commit.target_number,
							precommits,
						},
						votes_ancestries: self.justification.votes_ancestries.clone(),
					}
					.into();
				return legacy.encode()
			}
		}
		self.encode()
	}

	/// Decode a justification, falling back to legacy untagged Ed25519 encoding for pre-cutover
	/// historical blocks when `Id` supports legacy Ed25519 conversion.
	pub fn decode_maybe_legacy(encoded: &[u8]) -> Result<Self, codec::Error> {
		match decode_bounded_justification::<Block, Id>(encoded) {
			Ok(j) => Ok(j),
			Err(err) if !Id::IS_LEGACY_ED25519 => {
				let legacy = decode_bounded_justification::<Block, AuthorityId>(encoded)
					.map_err(|_| err)?;
				Self::from_legacy(legacy).ok_or_else(|| {
					codec::Error::from("legacy Ed25519 justification unsupported by GRANDPA scheme")
				})
			},
			Err(err) => Err(err),
		}
	}

	/// Decode using the active voter set as a hint so pre-cutover Ed25519 sets try legacy
	/// decoding first (eliminating any ambiguity) while still accepting parameterized wire format.
	pub fn decode_for_voters(
		encoded: &[u8],
		voters: &VoterSet<Id>,
	) -> Result<Self, ClientError> {
		if !Id::IS_LEGACY_ED25519 && voters.iter().all(|(id, _)| id.as_legacy_ed25519().is_some()) {
			if let Ok(legacy) = decode_bounded_justification::<Block, AuthorityId>(encoded) {
				if let Some(converted) = Self::from_legacy(legacy) {
					return Ok(converted)
				}
			}
		}
		Self::decode_maybe_legacy(encoded).map_err(|_| ClientError::JustificationDecode)
	}

	/// Create a GRANDPA justification from the given commit. This method
	/// assumes the commit is valid and well-formed.
	pub fn from_commit<C>(
		client: &Arc<C>,
		round: u64,
		commit: Commit<Block::Header, Id::GrandpaSignature, Id>,
	) -> Result<Self, Error>
	where
		C: HeaderBackend<Block>,
	{
		let mut votes_ancestries_hashes = HashSet::new();
		let mut votes_ancestries = Vec::new();

		let error = || {
			let msg = "invalid precommits for target commit".to_string();
			Err(Error::Client(ClientError::BadJustification(msg)))
		};

		// we pick the precommit for the lowest block as the base that
		// should serve as the root block for populating ancestry (i.e.
		// collect all headers from all precommit blocks to the base)
		let (base_hash, base_number) = match commit
			.precommits
			.iter()
			.map(|signed| &signed.precommit)
			.min_by_key(|precommit| precommit.target_number)
			.map(|precommit| (precommit.target_hash, precommit.target_number))
		{
			None => return error(),
			Some(base) => base,
		};

		for signed in commit.precommits.iter() {
			let mut current_hash = signed.precommit.target_hash;
			loop {
				if current_hash == base_hash {
					break
				}

				match client.header(current_hash)? {
					Some(current_header) => {
						// NOTE: this should never happen as we pick the lowest block
						// as base and only traverse backwards from the other blocks
						// in the commit. but better be safe to avoid an unbound loop.
						if *current_header.number() <= base_number {
							return error()
						}

						let parent_hash = *current_header.parent_hash();
						if votes_ancestries_hashes.insert(current_hash) {
							votes_ancestries.push(current_header);
						}

						current_hash = parent_hash;
					},
					_ => return error(),
				}
			}
		}

		Ok(sp_consensus_grandpa::GrandpaJustification { round, commit, votes_ancestries }.into())
	}

	/// Decode a GRANDPA justification and validate the commit and the votes'
	/// ancestry proofs finalize the given block.
	pub fn decode_and_verify_finalizes(
		encoded: &[u8],
		finalized_target: (Block::Hash, NumberFor<Block>),
		set_id: u64,
		voters: &VoterSet<Id>,
	) -> Result<Self, ClientError>
	where
		NumberFor<Block>: finality_grandpa::BlockNumberOps,
	{
		let justification = Self::decode_for_voters(encoded, voters)?;

		if (
			justification.justification.commit.target_hash,
			justification.justification.commit.target_number,
		) != finalized_target
		{
			let msg = "invalid commit target in grandpa justification".to_string();
			Err(ClientError::BadJustification(msg))
		} else {
			justification.verify_with_voter_set(set_id, voters).map(|_| justification)
		}
	}

	/// Validate the commit and the votes' ancestry proofs.
	pub fn verify(&self, set_id: u64, authorities: &AuthorityList<Id>) -> Result<(), ClientError>
	where
		NumberFor<Block>: finality_grandpa::BlockNumberOps,
	{
		let voters = VoterSet::new(authorities.iter().cloned())
			.ok_or(ClientError::Consensus(sp_consensus::Error::InvalidAuthoritiesSet))?;

		self.verify_with_voter_set(set_id, &voters)
	}

	/// Validate the commit and the votes' ancestry proofs.
	pub(crate) fn verify_with_voter_set(
		&self,
		set_id: u64,
		voters: &VoterSet<Id>,
	) -> Result<(), ClientError>
	where
		NumberFor<Block>: finality_grandpa::BlockNumberOps,
	{
		use finality_grandpa::Chain;

		let ancestry_chain = AncestryChain::<Block>::new(&self.justification.votes_ancestries);

		match finality_grandpa::validate_commit(&self.justification.commit, voters, &ancestry_chain)
		{
			Ok(ref result) if result.is_valid() => {},
			_ => {
				let msg = "invalid commit in grandpa justification".to_string();
				return Err(ClientError::BadJustification(msg))
			},
		}

		// we pick the precommit for the lowest block as the base that
		// should serve as the root block for populating ancestry (i.e.
		// collect all headers from all precommit blocks to the base)
		let base_hash = self
			.justification
			.commit
			.precommits
			.iter()
			.map(|signed| &signed.precommit)
			.min_by_key(|precommit| precommit.target_number)
			.map(|precommit| precommit.target_hash)
			.expect(
				"can only fail if precommits is empty; \
				 commit has been validated above; \
				 valid commits must include precommits; \
				 qed.",
			);

		let mut buf = Vec::new();
		let mut visited_hashes = HashSet::new();
		for signed in self.justification.commit.precommits.iter() {
			if !sp_consensus_grandpa::check_message_signature_with_buffer(
				&finality_grandpa::Message::Precommit(signed.precommit.clone()),
				&signed.id,
				&signed.signature,
				self.justification.round,
				set_id,
				&mut buf,
			) {
				return Err(ClientError::BadJustification(
					"invalid signature for precommit in grandpa justification".to_string(),
				))
			}

			if base_hash == signed.precommit.target_hash {
				continue
			}

			match ancestry_chain.ancestry(base_hash, signed.precommit.target_hash) {
				Ok(route) => {
					// ancestry starts from parent hash but the precommit target hash has been
					// visited
					visited_hashes.insert(signed.precommit.target_hash);
					for hash in route {
						visited_hashes.insert(hash);
					}
				},
				_ =>
					return Err(ClientError::BadJustification(
						"invalid precommit ancestry proof in grandpa justification".to_string(),
					)),
			}
		}

		let ancestry_hashes: HashSet<_> = self
			.justification
			.votes_ancestries
			.iter()
			.map(|h: &Block::Header| h.hash())
			.collect();

		if visited_hashes != ancestry_hashes {
			return Err(ClientError::BadJustification(
				"invalid precommit ancestries in grandpa justification with unused headers"
					.to_string(),
			))
		}

		Ok(())
	}

	/// The target block number and hash that this justifications proves finality for.
	pub fn target(&self) -> (NumberFor<Block>, Block::Hash) {
		(self.justification.commit.target_number, self.justification.commit.target_hash)
	}
}

/// A utility trait implementing `finality_grandpa::Chain` using a given set of headers.
/// This is useful when validating commits, using the given set of headers to
/// verify a valid ancestry route to the target commit block.
struct AncestryChain<Block: BlockT> {
	ancestry: HashMap<Block::Hash, Block::Header>,
}

impl<Block: BlockT> AncestryChain<Block> {
	fn new(ancestry: &[Block::Header]) -> AncestryChain<Block> {
		let ancestry: HashMap<_, _> =
			ancestry.iter().cloned().map(|h: Block::Header| (h.hash(), h)).collect();

		AncestryChain { ancestry }
	}
}

impl<Block: BlockT> finality_grandpa::Chain<Block::Hash, NumberFor<Block>> for AncestryChain<Block>
where
	NumberFor<Block>: finality_grandpa::BlockNumberOps,
{
	fn ancestry(
		&self,
		base: Block::Hash,
		block: Block::Hash,
	) -> Result<Vec<Block::Hash>, GrandpaError> {
		let mut route = Vec::new();
		let mut current_hash = block;
		loop {
			if current_hash == base {
				break
			}
			match self.ancestry.get(&current_hash) {
				Some(current_header) => {
					current_hash = *current_header.parent_hash();
					route.push(current_hash);
				},
				_ => return Err(GrandpaError::NotDescendent),
			}
		}
		route.pop(); // remove the base

		Ok(route)
	}
}
