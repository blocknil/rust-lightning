// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Liquidity ads: a node's rates for adding funds to a channel, a peer's request to buy at one of
//! them, and the seller's signed answer.
//!
//! Blocknil patch (liquidity ads, for bLIP-36). The spec is lightning/bolts#1153 ("Extensible
//! Liquidity Ads", open), read at `t-bast/bolts` `910c07091ce30feddcf84f9cc7cd217bc05499ca`,
//! `07-routing-gossip.md` "Liquidity Ads"; the payment types 128 and 130 are bLIP-36's
//! (lightning/blips#36, `9dd08ea0dc7a9dab33b87e01c93f6007cb5e592c`, "Liquidity Ads HTLC payment
//! types"). The design is infra `docs/notes/blip36-stage-e-design.md`. Nothing in LDK acts on
//! these types yet: a seller's answer and a buyer's request come with bLIP-36's stage F.

use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::{Hash, HashEngine};
use bitcoin::secp256k1::ecdsa::Signature;
use bitcoin::secp256k1::{Message, PublicKey, Secp256k1, SecretKey, Signing, Verification};
use bitcoin::{Script, ScriptBuf};

use crate::io::{self, Read};
use crate::ln::msgs::DecodeError;
use crate::prelude::*;
use crate::types::payment::PaymentHash;
use crate::util::ser::{BigSize, FixedLengthReader, Readable, Writeable, Writer};

/// A seller's price for adding funds to a channel: the amounts it will add at this price, and the
/// fee it charges for them (liquidity ads' `funding_rate`).
///
/// Encoded as 20 bytes, big-endian, in the order of the fields. Two rates are the same rate only
/// if every field is equal: a seller rejects a request whose rate isn't one it offers, and a buyer
/// rejects an answer whose rate isn't the one it asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FundingRate {
	/// The smallest amount the seller will add at this rate.
	pub min_funding_amount_sat: u32,
	/// The largest amount the seller will add at this rate.
	pub max_funding_amount_sat: u32,
	/// The weight of the seller's own inputs and outputs it charges for, at the funding feerate.
	pub funding_weight: u16,
	/// The proportional fee, in basis points (1/10_000) of the funds paid for.
	pub funding_fee_basis: u16,
	/// The fixed fee.
	pub funding_fee_base_sat: u32,
	/// The extra fixed fee when the funds open a new channel.
	pub channel_creation_fee_sat: u32,
}

impl Writeable for FundingRate {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), io::Error> {
		self.min_funding_amount_sat.write(w)?;
		self.max_funding_amount_sat.write(w)?;
		self.funding_weight.write(w)?;
		self.funding_fee_basis.write(w)?;
		self.funding_fee_base_sat.write(w)?;
		self.channel_creation_fee_sat.write(w)
	}
}

// Blocknil patch (bLIP-36 G2): since G2 this is also a storage format: a stored channel holds
// it inside the record of a purchase (`LiquidityPurchase`). Reading it more strictly than it
// was written can make a stored channel unreadable, so any tightening must accept every value
// an earlier build may have stored.
impl Readable for FundingRate {
	fn read<R: Read>(r: &mut R) -> Result<Self, DecodeError> {
		Ok(Self {
			min_funding_amount_sat: Readable::read(r)?,
			max_funding_amount_sat: Readable::read(r)?,
			funding_weight: Readable::read(r)?,
			funding_fee_basis: Readable::read(r)?,
			funding_fee_base_sat: Readable::read(r)?,
			channel_creation_fee_sat: Readable::read(r)?,
		})
	}
}

/// How the buyer pays the fee: the payment types we know.
///
/// Type 129 (`from_future_htlc_with_preimage`) is not one of them: we never offer it (the buyer
/// would reveal a preimage before holding the money), so a request that uses it reads as
/// [`PaymentDetails::Unknown`] and is rejected like any type not offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PaymentType {
	/// Type 0, `from_channel_balance`: the fee moves from the buyer's balance during the funding.
	FromChannelBalance,
	/// Type 128, `from_future_htlc` (bLIP-36): the fee is taken from the payments relayed once the
	/// funds are added.
	FromFutureHtlc,
	/// Type 130, `from_channel_balance_for_future_htlc` (bLIP-36): as type 0, for payments that are
	/// relayed once the funds are added.
	FromChannelBalanceForFutureHtlc,
}

impl PaymentType {
	/// The type's number, which is also its bit in [`PaymentTypes`].
	pub fn number(&self) -> u16 {
		match self {
			PaymentType::FromChannelBalance => 0,
			PaymentType::FromFutureHtlc => 128,
			PaymentType::FromChannelBalanceForFutureHtlc => 130,
		}
	}
}

/// The payment types a seller supports: a bitfield where the bit numbered after a type is set
/// (liquidity ads' `payment_types`).
///
/// The bits are in BOLT 9 order: bit `n` is bit `n % 8` of byte `len - 1 - n / 8`. The bitfield is
/// kept exactly as received, bits we don't know included, so it is written back byte for byte; a
/// buyer MUST ignore types it doesn't know, which [`Self::supports`] does by answering only for
/// [`PaymentType`]s.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PaymentTypes(Vec<u8>);

impl PaymentTypes {
	/// The bitfield with exactly these types set, in the fewest bytes.
	pub fn new(types: &[PaymentType]) -> Self {
		let len = types.iter().map(|t| t.number() as usize / 8 + 1).max().unwrap_or(0);
		let mut bytes = vec![0u8; len];
		for t in types {
			let n = t.number() as usize;
			bytes[len - 1 - n / 8] |= 1 << (n % 8);
		}
		Self(bytes)
	}

	/// Whether the bit of `payment_type` is set.
	pub fn supports(&self, payment_type: PaymentType) -> bool {
		let n = payment_type.number() as usize;
		let len = self.0.len();
		n / 8 < len && self.0[len - 1 - n / 8] & (1 << (n % 8)) != 0
	}

	/// The bitfield's bytes, as they are written.
	pub fn as_bytes(&self) -> &[u8] {
		&self.0
	}
}

impl Writeable for PaymentTypes {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), io::Error> {
		// The length is a u16 on the wire; a bitfield we build is at most 17 bytes, and one we
		// read came with a u16 length.
		(self.0.len() as u16).write(w)?;
		w.write_all(&self.0)
	}
}

impl Readable for PaymentTypes {
	fn read<R: Read>(r: &mut R) -> Result<Self, DecodeError> {
		let len: u16 = Readable::read(r)?;
		let mut bytes = vec![0u8; len as usize];
		r.read_exact(&mut bytes)?;
		Ok(Self(bytes))
	}
}

/// A seller's rates and the payment types it supports (liquidity ads' `will_fund_rates`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WillFundRates {
	/// The rates, each for a range of amounts.
	pub funding_rates: Vec<FundingRate>,
	/// The payment types the seller supports.
	pub payment_types: PaymentTypes,
}

impl Writeable for WillFundRates {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), io::Error> {
		// A u16 count on the wire. A seller offers a handful of rates; more than u16::MAX could
		// not fit a message anyway.
		debug_assert!(self.funding_rates.len() <= u16::MAX as usize);
		(self.funding_rates.len() as u16).write(w)?;
		for rate in &self.funding_rates {
			rate.write(w)?;
		}
		self.payment_types.write(w)
	}
}

impl Readable for WillFundRates {
	fn read<R: Read>(r: &mut R) -> Result<Self, DecodeError> {
		let count: u16 = Readable::read(r)?;
		// Read one by one rather than allocating `count` up front: each rate is backed by 20
		// bytes actually read.
		let mut funding_rates = Vec::new();
		for _ in 0..count {
			funding_rates.push(Readable::read(r)?);
		}
		Ok(Self { funding_rates, payment_types: Readable::read(r)? })
	}
}

/// A seller's rates as an `init` message carries them. Liquidity ads puts them at TLV 5
/// (`option_will_fund`); eclair sends them at 1339. Each is kept as read, so a round trip is
/// exact and a disagreement between the two can be seen.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct InitWillFundRates {
	/// The rates at TLV 5.
	pub tlv_5: Option<WillFundRates>,
	/// The rates at TLV 1339.
	pub tlv_1339: Option<WillFundRates>,
}

impl InitWillFundRates {
	/// What a seller sends: the same rates at both TLVs, so a peer reading either finds them.
	pub fn both(rates: WillFundRates) -> Self {
		Self { tlv_5: Some(rates.clone()), tlv_1339: Some(rates) }
	}

	/// The rates to use: TLV 5's if present, else TLV 1339's. TLV 5 is the spec's number, so it
	/// wins when the two disagree.
	pub fn rates(&self) -> Option<&WillFundRates> {
		self.tlv_5.as_ref().or(self.tlv_1339.as_ref())
	}

	/// Whether both TLVs are present and carry different rates.
	pub fn disagree(&self) -> bool {
		match (&self.tlv_5, &self.tlv_1339) {
			(Some(tlv_5), Some(tlv_1339)) => tlv_5 != tlv_1339,
			_ => false,
		}
	}
}

/// What a request says about how the fee is paid: one TLV record whose type is the payment type
/// (liquidity ads' `payment_type`, "encoded using the TLV format").
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum PaymentDetails {
	/// Type 0, `from_channel_balance`. Its value is empty.
	FromChannelBalance,
	/// Type 128, `from_future_htlc`: the payments whose relay pays the fee.
	///
	/// The list is read as sent: the spec's encoding allows it to be empty or to repeat a hash, so
	/// a seller checks it before acting on it.
	FromFutureHtlc {
		/// The payments' hashes.
		payment_hashes: Vec<PaymentHash>,
	},
	/// Type 130, `from_channel_balance_for_future_htlc`: the payments the funds are added for.
	///
	/// The list is read as sent: the spec's encoding allows it to be empty or to repeat a hash, so
	/// a seller checks it before acting on it.
	FromChannelBalanceForFutureHtlc {
		/// The payments' hashes.
		payment_hashes: Vec<PaymentHash>,
	},
	/// Any other type, 129 included, kept as read. It is read rather than refused so that a seller
	/// can reject the funding attempt, as liquidity ads says, instead of failing the message.
	///
	/// Never built for types 0, 128 or 130, which have their own variants: it would compare
	/// unequal to the same record read back, or write bytes the reader refuses.
	Unknown {
		/// The payment type.
		payment_type: u64,
		/// The record's value, as read.
		data: Vec<u8>,
	},
}

impl PaymentDetails {
	/// The payment type this record carries.
	pub fn payment_type(&self) -> u64 {
		match self {
			PaymentDetails::FromChannelBalance => 0,
			PaymentDetails::FromFutureHtlc { .. } => 128,
			PaymentDetails::FromChannelBalanceForFutureHtlc { .. } => 130,
			PaymentDetails::Unknown { payment_type, .. } => *payment_type,
		}
	}

	/// The [`PaymentType`] this record is for, or `None` for a type we don't know, which a
	/// seller rejects (liquidity ads: a payment type it doesn't support).
	pub fn known_payment_type(&self) -> Option<PaymentType> {
		match self {
			PaymentDetails::FromChannelBalance => Some(PaymentType::FromChannelBalance),
			PaymentDetails::FromFutureHtlc { .. } => Some(PaymentType::FromFutureHtlc),
			PaymentDetails::FromChannelBalanceForFutureHtlc { .. } => {
				Some(PaymentType::FromChannelBalanceForFutureHtlc)
			},
			PaymentDetails::Unknown { .. } => None,
		}
	}
}

impl Writeable for PaymentDetails {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), io::Error> {
		BigSize(self.payment_type()).write(w)?;
		match self {
			PaymentDetails::FromChannelBalance => BigSize(0).write(w),
			PaymentDetails::FromFutureHtlc { payment_hashes }
			| PaymentDetails::FromChannelBalanceForFutureHtlc { payment_hashes } => {
				BigSize(payment_hashes.len() as u64 * 32).write(w)?;
				for hash in payment_hashes {
					w.write_all(&hash.0)?;
				}
				Ok(())
			},
			PaymentDetails::Unknown { payment_type, data } => {
				debug_assert!(![0, 128, 130].contains(payment_type));
				BigSize(data.len() as u64).write(w)?;
				w.write_all(data)
			},
		}
	}
}

// Blocknil patch (bLIP-36 G2): since G2 this is also a storage format: a stored channel holds
// it inside the record of a purchase (`LiquidityPurchase`). Reading it more strictly than it
// was written can make a stored channel unreadable, so any tightening must accept every value
// an earlier build may have stored.
impl Readable for PaymentDetails {
	fn read<R: Read>(r: &mut R) -> Result<Self, DecodeError> {
		let payment_type = BigSize::read(r)?.0;
		let len = BigSize::read(r)?.0;
		let mut value = FixedLengthReader::new(r, len);
		let details = match payment_type {
			0 => {
				if len != 0 {
					return Err(DecodeError::InvalidValue);
				}
				PaymentDetails::FromChannelBalance
			},
			128 | 130 => {
				if len % 32 != 0 {
					return Err(DecodeError::InvalidValue);
				}
				// One hash at a time, each backed by 32 bytes read, rather than allocating from
				// the length a peer sent.
				let mut payment_hashes = Vec::new();
				while value.bytes_remain() {
					let mut hash = [0u8; 32];
					value.read_exact(&mut hash)?;
					payment_hashes.push(PaymentHash(hash));
				}
				if payment_type == 128 {
					PaymentDetails::FromFutureHtlc { payment_hashes }
				} else {
					PaymentDetails::FromChannelBalanceForFutureHtlc { payment_hashes }
				}
			},
			_ => {
				let mut data = Vec::new();
				let mut chunk = [0u8; 64];
				while value.bytes_remain() {
					let n = value.read(&mut chunk)?;
					if n == 0 {
						return Err(DecodeError::ShortRead);
					}
					data.extend_from_slice(&chunk[..n]);
				}
				PaymentDetails::Unknown { payment_type, data }
			},
		};
		Ok(details)
	}
}

/// A buyer's request: an amount, at one of the seller's rates, paid by one of its payment types
/// (liquidity ads' `request_funds`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RequestFunds {
	/// The amount the buyer pays for.
	pub requested_sats: u64,
	/// The seller's rate the buyer chose.
	pub funding_rate: FundingRate,
	/// How the fee is paid.
	pub payment_details: PaymentDetails,
}

impl Writeable for RequestFunds {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), io::Error> {
		self.requested_sats.write(w)?;
		self.funding_rate.write(w)?;
		self.payment_details.write(w)
	}
}

// Blocknil patch (bLIP-36 G2): since G2 this is also a storage format: a stored channel holds
// it inside the record of a purchase (`LiquidityPurchase`). Reading it more strictly than it
// was written can make a stored channel unreadable, so any tightening must accept every value
// an earlier build may have stored.
impl Readable for RequestFunds {
	fn read<R: Read>(r: &mut R) -> Result<Self, DecodeError> {
		Ok(Self {
			requested_sats: Readable::read(r)?,
			funding_rate: Readable::read(r)?,
			payment_details: Readable::read(r)?,
		})
	}
}

/// A seller's answer to a request: the rate, the script of the funding output, and the seller's
/// signature over both with its node key (liquidity ads' `will_fund`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct WillFund {
	/// The rate of the request.
	pub funding_rate: FundingRate,
	/// The script of the funding output the funds go to.
	pub funding_script: ScriptBuf,
	/// The seller's signature over the rate and the script.
	pub signature: Signature,
}

/// The tag liquidity ads puts before the signed data, so the signature can't be used elsewhere.
const PURCHASE_TAG: &[u8] = b"liquidity_ads_purchase";

/// The digest a seller signs when it sells funds: `SHA256("liquidity_ads_purchase" ||
/// funding_rate || funding_script)`, with the rate in its 20-byte encoding and the script's bytes
/// without a length (liquidity ads, "Computing liquidity fees"; eclair's `signedData`).
pub fn purchase_digest(funding_rate: &FundingRate, funding_script: &Script) -> Sha256 {
	let mut engine = Sha256::engine();
	engine.input(PURCHASE_TAG);
	engine.input(&funding_rate.encode());
	engine.input(funding_script.as_bytes());
	Sha256::from_engine(engine)
}

/// Signs a purchase of funds at `funding_rate` into `funding_script` with `node_secret`, for
/// [`NodeSigner::sign_liquidity_ads_purchase`] implementations. It builds the digest itself
/// ([`purchase_digest`]) and signs deterministically (RFC 6979).
///
/// [`NodeSigner::sign_liquidity_ads_purchase`]: crate::sign::NodeSigner::sign_liquidity_ads_purchase
pub fn sign_purchase<C: Signing>(
	secp_ctx: &Secp256k1<C>, node_secret: &SecretKey, funding_rate: &FundingRate,
	funding_script: &Script,
) -> Signature {
	let digest = purchase_digest(funding_rate, funding_script);
	secp_ctx.sign_ecdsa(&Message::from_digest(digest.to_byte_array()), node_secret)
}

impl WillFund {
	/// Whether this answer is the seller's for the purchase the buyer requested, liquidity ads'
	/// three checks on `will_fund`: the rate is `expected_funding_rate`, the one requested; the
	/// script is `expected_funding_script`, the buyer's own; and the signature over the two
	/// verifies with the seller's node id. The rate and script the buyer expects are checked,
	/// never only the ones sent.
	///
	/// A high-S signature is refused, as LDK refuses it elsewhere; a node signer makes low-S ones.
	pub fn verify<C: Verification>(
		&self, secp_ctx: &Secp256k1<C>, seller_node_id: &PublicKey,
		expected_funding_rate: &FundingRate, expected_funding_script: &Script,
	) -> bool {
		if &self.funding_rate != expected_funding_rate {
			return false;
		}
		if self.funding_script.as_script() != expected_funding_script {
			return false;
		}
		let digest = purchase_digest(&self.funding_rate, &self.funding_script);
		let message = Message::from_digest(digest.to_byte_array());
		secp_ctx.verify_ecdsa(&message, &self.signature, seller_node_id).is_ok()
	}
}

impl Writeable for WillFund {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), io::Error> {
		self.funding_rate.write(w)?;
		// A u16 length, then the script: `ScriptBuf`'s own encoding.
		self.funding_script.write(w)?;
		self.signature.write(w)
	}
}

impl Readable for WillFund {
	fn read<R: Read>(r: &mut R) -> Result<Self, DecodeError> {
		Ok(Self {
			funding_rate: Readable::read(r)?,
			funding_script: Readable::read(r)?,
			signature: Readable::read(r)?,
		})
	}
}

/// The fee a buyer pays for funds bought at a [`FundingRate`], in sats. Only [`fees`] builds
/// one, and a stored purchase record reads one back only if its parts' sum, in msat, fits an
/// `i64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Fees {
	mining_sat: u64,
	service_sat: u64,
}

impl Fees {
	/// The seller's on-chain cost: its `funding_weight` at the funding feerate.
	pub fn mining_sat(&self) -> u64 {
		self.mining_sat
	}

	/// The fixed and proportional fees.
	pub fn service_sat(&self) -> u64 {
		self.service_sat
	}

	/// The whole fee.
	pub fn total_sat(&self) -> u64 {
		// `fees` bounds each part well below u64::MAX / 2, and a record read back is refused
		// unless the sum of its stored parts fits (`LiquidityPurchase::from_stored`).
		self.mining_sat + self.service_sat
	}
}

/// The fee for funds bought at `rate`, as liquidity ads' "Computing liquidity fees" writes it:
///
/// ```text
/// proportional = min(funding_amount, requested_sats) * funding_fee_basis / 10_000
/// mining       = funding_weight * funding_feerate_perkw / 1_000
/// service      = funding_fee_base_sat (+ channel_creation_fee_sat for a new channel) + proportional
/// ```
///
/// Each division rounds down on its own, as the spec writes them; a buyer and a seller must
/// compute the same fee to the sat, so this is the only place it is computed. For the same reason
/// the formula is frozen across releases: any change to it is a protocol change, needs the
/// maintainers' approval, and must still pass the `fees_fixed_table` test unchanged. For a splice,
/// `funding_amount_sat` is the seller's contribution and `funding_feerate_per_kw` the feerate of
/// `splice_init`; `is_channel_creation` is false.
///
/// Returns `Err` if `requested_sats` or `funding_amount_sat` is above 21 million bitcoin: such an
/// amount can't be funded, and the product could overflow. Every other input is bounded by its
/// width, so the fee always fits.
pub fn fees(
	rate: &FundingRate, funding_feerate_per_kw: u32, requested_sats: u64, funding_amount_sat: u64,
	is_channel_creation: bool,
) -> Result<Fees, ()> {
	let max_money = bitcoin::Amount::MAX_MONEY.to_sat();
	if requested_sats > max_money || funding_amount_sat > max_money {
		return Err(());
	}
	let paid_funding_contribution = core::cmp::min(funding_amount_sat, requested_sats);
	// At most 21e14 * 65_535 / 10_000, about 1.4e16: fits a u64 after the division, not before.
	let proportional =
		(paid_funding_contribution as u128 * rate.funding_fee_basis as u128 / 10_000) as u64;
	let mining = rate.funding_weight as u64 * funding_feerate_per_kw as u64 / 1_000;
	let mut service = rate.funding_fee_base_sat as u64 + proportional;
	if is_channel_creation {
		service += rate.channel_creation_fee_sat as u64;
	}
	Ok(Fees { mining_sat: mining, service_sat: service })
}

/// A purchase of funds in a splice, as one side records it once the buyer's `request_funds` and
/// the seller's `will_fund` have been exchanged: what was asked for, what the seller adds, at
/// which feerate, and the fee those come to.
///
/// Liquidity ads, "Computing liquidity fees" (`07-routing-gossip.md:1202-1204`): "When
/// `request_funds` and `will_fund` have been exchanged, the buyer agrees to pay fees to the
/// seller for the funding they provide". This record is that agreement. Each side builds it
/// once, when it agrees: the seller when it accepts the request, the buyer when the seller's
/// answer has passed its checks. Every later step reads it; none computes the fee again.
///
/// Its inputs are wire values only, the same on both sides: the request (sent in `splice_init`),
/// the feerate of `splice_init` and the seller's contribution in `splice_ack`. So the two sides'
/// records differ only in [`Self::is_buyer`]. [`Self::new`] builds one, computing [`Self::fees`]
/// with [`fees`]; a record read back keeps the fee it was stored with, which is the one agreed.
///
/// Blocknil patch (bLIP-36 stage G, steps G1 and G2; infra `docs/notes/blip36-stage-g-design.md`
/// §5 and §6). Kept with the round under negotiation, then with the splice candidate the round
/// produced, and written with them, until the splice locks: the seller needs it after a restart
/// to refuse a replacement of the purchase (G5). It does not by itself meet bLIP-36 line 227,
/// where a buyer paying with `from_future_htlc` "MUST persist the liquidity fees owed for this
/// funding transaction and the corresponding `payment_hash`es" for the `update_add_htlc`s that
/// arrive after the lock: that is met past the lock, in ldk-node (stage F's F13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiquidityPurchase {
	is_buyer: bool,
	request: RequestFunds,
	seller_contribution_sats: u64,
	funding_feerate_per_kw: u32,
	fees: Fees,
}

impl LiquidityPurchase {
	/// The record of a purchase of funds in a splice, `is_buyer` saying which side we are.
	///
	/// `seller_contribution_sats` is the seller's `funding_contribution_satoshis` in
	/// `splice_ack`, and `funding_feerate_per_kw` the feerate of `splice_init`. The fee is
	/// computed by [`fees`] for an existing channel, so it counts the smaller of the seller's
	/// contribution and the amount requested.
	///
	/// Returns `Err` where [`fees`] does, and where the fee in msat would not fit an `i64`, so
	/// that [`Self::fee_shift_msat`] can't fail. Neither happens for a contribution the rate's
	/// range allows (at most `u32::MAX` sats, row 12 of the fixed table).
	pub fn new(
		is_buyer: bool, request: RequestFunds, seller_contribution_sats: u64,
		funding_feerate_per_kw: u32,
	) -> Result<Self, ()> {
		let fees = fees(
			&request.funding_rate,
			funding_feerate_per_kw,
			request.requested_sats,
			seller_contribution_sats,
			false,
		)?;
		// A test of a fee mismatch puts the buyer's fee off from the seller's.
		#[cfg(test)]
		let fees = if is_buyer {
			let skew_sat = test_switches::buyer_fee_skew_sat();
			Fees { mining_sat: fees.mining_sat, service_sat: fees.service_sat + skew_sat }
		} else {
			fees
		};
		if !Self::fee_fits(&fees) {
			return Err(());
		}
		Ok(Self { is_buyer, request, seller_contribution_sats, funding_feerate_per_kw, fees })
	}

	/// Whether the fee's two parts add up without overflow and the total in msat fits an `i64`,
	/// so that [`Fees::total_sat`] and [`Self::fee_shift_msat`] can't overflow.
	fn fee_fits(fees: &Fees) -> bool {
		fees.mining_sat
			.checked_add(fees.service_sat)
			.and_then(|sat| sat.checked_mul(1000))
			.is_some_and(|msat| msat <= i64::MAX as u64)
	}

	/// Blocknil patch (bLIP-36 G2): the record as it was stored, with the fee stored in it, which
	/// is the fee both sides agreed when the round was (for types 0 and 130, the one their
	/// commitments carry). The
	/// fee is not computed again: if a later release changed what [`fees`] or [`Self::new`]
	/// give, recomputing would put this node's balances at odds with its peer's and its own
	/// signed commitments. It is refused only if the stored fee would overflow the arithmetic
	/// done on it ([`Self::fee_fits`]).
	fn from_stored(
		is_buyer: bool, request: RequestFunds, seller_contribution_sats: u64,
		funding_feerate_per_kw: u32, fees: Fees,
	) -> Result<Self, DecodeError> {
		if !Self::fee_fits(&fees) {
			return Err(DecodeError::InvalidValue);
		}
		Ok(Self { is_buyer, request, seller_contribution_sats, funding_feerate_per_kw, fees })
	}

	/// Whether we are the buyer: the side that asked for the funds and pays the fee.
	pub fn is_buyer(&self) -> bool {
		self.is_buyer
	}

	/// The buyer's request: the amount, the rate, how the fee is paid and, for types 128 and
	/// 130, the payments' hashes.
	pub fn request(&self) -> &RequestFunds {
		&self.request
	}

	/// What the seller adds to the channel, as `splice_ack` says.
	pub fn seller_contribution_sats(&self) -> u64 {
		self.seller_contribution_sats
	}

	/// The feerate of the splice, as `splice_init` says.
	pub fn funding_feerate_per_kw(&self) -> u32 {
		self.funding_feerate_per_kw
	}

	/// The fee agreed when the record was built (by [`Self::new`], with [`fees`]), kept as stored
	/// when the record is read back.
	pub fn fees(&self) -> Fees {
		self.fees
	}

	/// What the fee does to our balance in the splice's funding, in msat: the whole fee taken
	/// from the buyer and given to the seller when it is paid from the buyer's channel balance
	/// (types 0, `from_channel_balance`, and 130, `from_channel_balance_for_future_htlc`), and
	/// nothing for every other type: with 128 the fee is taken from the payments relayed later,
	/// outside the splice, and 129 and unknown types are never sold.
	///
	/// Liquidity ads, `from_channel_balance` (`07-routing-gossip.md:1254-1256`): the fee "is
	/// taken from the buyer's transaction inputs and added to the seller's channel balance
	/// during the funding flow"; bLIP-36 lines 78-81 for type 130 in a splice.
	pub fn fee_shift_msat(&self) -> i64 {
		match self.request.payment_details {
			PaymentDetails::FromChannelBalance
			| PaymentDetails::FromChannelBalanceForFutureHtlc { .. } => {
				// Fits: checked in `new` and in `from_stored`.
				let fee_msat = (self.fees.total_sat() * 1000) as i64;
				if self.is_buyer {
					-fee_msat
				} else {
					fee_msat
				}
			},
			PaymentDetails::FromFutureHtlc { .. } | PaymentDetails::Unknown { .. } => 0,
		}
	}
}

/// Blocknil patch (bLIP-36 G2): a purchase is written as a TLV stream of its fields, the fee
/// included: the fee is the one agreed when the round was, and it is never computed again
/// to stand in for it.
impl Writeable for LiquidityPurchase {
	fn write<W: Writer>(&self, w: &mut W) -> Result<(), io::Error> {
		write_tlv_fields!(w, {
			(0, self.is_buyer, required),
			(2, self.request, required),
			(4, self.seller_contribution_sats, required),
			(6, self.funding_feerate_per_kw, required),
			(8, self.fees.mining_sat, required),
			(10, self.fees.service_sat, required),
		});
		Ok(())
	}
}

/// Blocknil patch (bLIP-36 G2): read back with the fee that was written, through
/// [`LiquidityPurchase::from_stored`], and refused only if that fee would overflow. Refusing a
/// record whose fee is not the one [`LiquidityPurchase::new`] computes today would refuse the
/// whole channel manager, so the node would not start, for a change in a later release that
/// the record itself doesn't depend on (Esra, 2026-12-08: "Keep the stored fee"). The stored
/// fee and the recomputed one are equal while `fees` keeps its frozen formula
/// (`fees_fixed_table`); debug builds assert it.
impl Readable for LiquidityPurchase {
	fn read<R: Read>(r: &mut R) -> Result<Self, DecodeError> {
		_init_and_read_len_prefixed_tlv_fields!(r, {
			(0, is_buyer, required),
			(2, request, required),
			(4, seller_contribution_sats, required),
			(6, funding_feerate_per_kw, required),
			(8, mining_sat, required),
			(10, service_sat, required),
		});
		let written =
			Fees { mining_sat: mining_sat.0.unwrap(), service_sat: service_sat.0.unwrap() };
		let purchase = Self::from_stored(
			is_buyer.0.unwrap(),
			request.0.unwrap(),
			seller_contribution_sats.0.unwrap(),
			funding_feerate_per_kw.0.unwrap(),
			written,
		)?;
		#[cfg(test)]
		let check_stored_fee = !test_switches::stored_fee_check_off();
		#[cfg(not(test))]
		let check_stored_fee = true;
		if check_stored_fee {
			debug_assert_eq!(
				Self::new(
					purchase.is_buyer,
					purchase.request.clone(),
					purchase.seller_contribution_sats,
					purchase.funding_feerate_per_kw,
				)
				.map(|recomputed| recomputed.fees),
				Ok(written),
				"a stored liquidity fee is not the one `new` computes from its record",
			);
		}
		Ok(purchase)
	}
}

/// Whether a buyer can pay for funds from its channel balance: bLIP-36's seller should reject a
/// purchase paid any other way, and its buyer must pay this way, when the buyer "has enough
/// channel balance to pay the liquidity fees". bLIP-36 doesn't say how "enough" is computed; both
/// sides call this one function, so they reach the same answer.
///
/// - `floor_balance_msat`: the buyer's balance as LDK counts it for a splice: the lower of its
///   balances on the two commitments, after pending HTLCs, and for the channel's funder after the
///   anchors and the fee of a commitment with one more HTLC.
/// - `fee_sat`: the fee from [`fees`], in sats.
/// - `onchain_share_sat`: the buyer's share of the splice transaction's fee.
/// - `new_reserve_sat`: the buyer's reserve after the splice, from [`splice_reserve_sat`].
///
/// True when `floor_balance_msat >= (onchain_share_sat + fee_sat + new_reserve_sat) * 1000`.
/// Equality is enough, as in LDK's own reserve check. An overflowing sum answers false.
pub fn can_buy(
	floor_balance_msat: u64, fee_sat: u64, onchain_share_sat: u64, new_reserve_sat: u64,
) -> bool {
	onchain_share_sat
		.checked_add(fee_sat)
		.and_then(|sum| sum.checked_add(new_reserve_sat))
		.and_then(|sum| sum.checked_mul(1000))
		.map_or(false, |needed_msat| floor_balance_msat >= needed_msat)
}

/// The reserve a buyer must keep after a splice to `post_channel_value_sat`, computed the way LDK
/// computes it for the splice, so buyer and seller pass [`can_buy`] the same number.
///
/// The inputs are those of the reserve the buyer's counterparty selected for it:
/// - on the buyer's own node, `dust_limit_sat` is the channel's holder dust limit, and
///   `is_0reserve` is whether the counterparty-selected reserve is zero today;
/// - on the seller's node, `dust_limit_sat` is the channel's counterparty dust limit, and
///   `is_0reserve` is whether the holder-selected reserve is zero today.
///
/// Both name the same number, set from the buyer's dust limit. Both sides pass the same
/// `post_channel_value_sat`, known to both before the request: the channel's value plus the
/// amount requested.
///
/// `None` if `post_channel_value_sat` is below `dust_limit_sat`; a caller treats that, and an
/// overflow computing `post_channel_value_sat`, as "cannot buy".
pub fn splice_reserve_sat(
	post_channel_value_sat: u64, dust_limit_sat: u64, is_0reserve: bool,
) -> Option<u64> {
	crate::ln::channel::get_v2_channel_reserve_satoshis(
		post_channel_value_sat,
		dust_limit_sat,
		is_0reserve,
	)
	.ok()
}

/// Blocknil patch (bLIP-36 G4a): switches for tests only, never built outside `cfg(test)`.
///
/// Types 0 and 130 have the liquidity fee move inside the splice (G4a), but are still refused
/// by the seller at accept and can't be asked for by the buyer: that refusal is lifted only in
/// a later step (G4b). [`lift_fee_from_channel_balance_refusal`] lifts it for the tests of the
/// fee's move, on both sides. [`skew_buyer_fee`] puts the fee a buyer computes off from the
/// seller's, so that the two sides sign different commitments.
///
/// Both are thread-local: a test's nodes run on its thread, and no other test sees them. Each
/// returns a guard that puts back the value the switch had before it when dropped, so that
/// guards may nest.
#[cfg(test)]
pub(crate) mod test_switches {
	use core::cell::Cell;

	std::thread_local! {
		static FEE_FROM_CHANNEL_BALANCE_SOLD: Cell<bool> = Cell::new(false);
		static BUYER_FEE_SKEW_SAT: Cell<u64> = Cell::new(0);
		static STORED_FEE_CHECK_OFF: Cell<bool> = Cell::new(false);
	}

	/// Puts back, when dropped, the value its switch had before it was set.
	#[must_use]
	pub(crate) enum Guard {
		Sold(bool),
		FeeSkew(u64),
		StoredFeeCheckOff(bool),
	}

	impl Drop for Guard {
		fn drop(&mut self) {
			match *self {
				Guard::Sold(previous) => {
					FEE_FROM_CHANNEL_BALANCE_SOLD.with(|sold| sold.set(previous))
				},
				Guard::FeeSkew(previous) => BUYER_FEE_SKEW_SAT.with(|skew| skew.set(previous)),
				Guard::StoredFeeCheckOff(previous) => {
					STORED_FEE_CHECK_OFF.with(|off| off.set(previous))
				},
			}
		}
	}

	/// Types 0 and 130 are sold and may be asked for until the guard is dropped.
	pub(crate) fn lift_fee_from_channel_balance_refusal() -> Guard {
		Guard::Sold(FEE_FROM_CHANNEL_BALANCE_SOLD.with(|sold| sold.replace(true)))
	}

	/// Whether types 0 and 130 are sold and may be asked for.
	pub(crate) fn fee_from_channel_balance_sold() -> bool {
		FEE_FROM_CHANNEL_BALANCE_SOLD.with(|sold| sold.get())
	}

	/// A buyer's record of a purchase has a service fee `skew_sat` above what [`super::fees`]
	/// computes, until the guard is dropped. A seller's record is not touched.
	pub(crate) fn skew_buyer_fee(skew_sat: u64) -> Guard {
		Guard::FeeSkew(BUYER_FEE_SKEW_SAT.with(|skew| skew.replace(skew_sat)))
	}

	pub(super) fn buyer_fee_skew_sat() -> u64 {
		BUYER_FEE_SKEW_SAT.with(|skew| skew.get())
	}

	/// A purchase record is read without the debug assertion that its stored fee is the one
	/// [`super::LiquidityPurchase::new`] computes, until the guard is dropped, so a test can read
	/// a record whose fee differs through the real reader.
	pub(crate) fn turn_off_stored_fee_check() -> Guard {
		Guard::StoredFeeCheckOff(STORED_FEE_CHECK_OFF.with(|off| off.replace(true)))
	}

	pub(super) fn stored_fee_check_off() -> bool {
		STORED_FEE_CHECK_OFF.with(|off| off.get())
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use bitcoin::hex::FromHex;

	fn hex(s: &str) -> Vec<u8> {
		let s: String = s.split_whitespace().collect();
		Vec::<u8>::from_hex(&s).unwrap()
	}

	fn assert_round_trip<T: Readable + Writeable + PartialEq + core::fmt::Debug>(
		bytes: &[u8], expected: &T,
	) {
		let mut reader = bytes;
		let read: T = Readable::read(&mut reader).unwrap();
		assert!(reader.is_empty(), "bytes left after reading");
		assert_eq!(&read, expected);
		assert_eq!(read.encode(), bytes);
	}

	fn read_fails<T: Readable + core::fmt::Debug>(bytes: &[u8]) -> DecodeError {
		<T as Readable>::read(&mut &bytes[..]).unwrap_err()
	}

	// The two rates of bolts#1153's `liquidity-ads.json` (`node_announcement`), which eclair's
	// codec tests also use (`LightningMessageCodecsSpec.scala:491-500`).
	fn rate_1() -> FundingRate {
		FundingRate {
			min_funding_amount_sat: 100_000,
			max_funding_amount_sat: 500_000,
			funding_weight: 550,
			funding_fee_basis: 100,
			funding_fee_base_sat: 5_000,
			channel_creation_fee_sat: 1_000,
		}
	}
	fn rate_2() -> FundingRate {
		FundingRate {
			min_funding_amount_sat: 500_000,
			max_funding_amount_sat: 5_000_000,
			funding_weight: 1100,
			funding_fee_basis: 75,
			funding_fee_base_sat: 0,
			channel_creation_fee_sat: 1_500,
		}
	}

	// eclair's two payment hashes (`LightningMessageCodecsSpec.scala:530-533`).
	fn hashes() -> Vec<PaymentHash> {
		vec![
			PaymentHash(
				<[u8; 32]>::from_hex(
					"80417c0c91deb72606958425ea1552a045a55a250e91870231b486dcb2106734",
				)
				.unwrap(),
			),
			PaymentHash(
				<[u8; 32]>::from_hex(
					"d662b36d54c6d1c2a0227cdc114d12c578c25ab6ec664eebaa440d7e493eba47",
				)
				.unwrap(),
			),
		]
	}

	#[test]
	fn funding_rates_match_the_spec_vectors() {
		assert_round_trip(&hex("000186a0 0007a120 0226 0064 00001388 000003e8"), &rate_1());
		assert_round_trip(&hex("0007a120 004c4b40 044c 004b 00000000 000005dc"), &rate_2());
		assert_eq!(rate_1().encode().len(), 20);
	}

	#[test]
	fn will_fund_rates_match_the_spec_vector() {
		// bolts#1153 `liquidity-ads.json`: the `option_will_fund` value of the node announcement
		// (TLV `05 2d`): two rates, and a one-byte bitfield with type 0.
		let rates = WillFundRates {
			funding_rates: vec![rate_1(), rate_2()],
			payment_types: PaymentTypes::new(&[PaymentType::FromChannelBalance]),
		};
		assert_round_trip(
			&hex("0002 000186a00007a1200226006400001388000003e8 0007a120004c4b40044c004b00000000000005dc 0001 01"),
			&rates,
		);
	}

	#[test]
	fn payment_types_keep_unknown_bits() {
		// eclair e.2 (`LightningMessageCodecsSpec.scala:572`): one rate and a 27-byte bitfield
		// with bits 0, 75 and 211. It reads, re-encodes byte for byte, and answers only for the
		// types we know.
		let bytes = hex("0001 000186a00007a120022600640000138800000000 001b 080000000000000000000000000000000008000000000000000001");
		let read: WillFundRates = Readable::read(&mut &bytes[..]).unwrap();
		assert_eq!(read.encode(), bytes);
		assert_eq!(read.payment_types.as_bytes().len(), 27);
		assert!(read.payment_types.supports(PaymentType::FromChannelBalance));
		assert!(!read.payment_types.supports(PaymentType::FromFutureHtlc));
		assert!(!read.payment_types.supports(PaymentType::FromChannelBalanceForFutureHtlc));

		// eclair c.2's bitfield: 0, 128, 129, 130 and 211.
		let bytes = hex("001b 080000000000000000000700000000000000000000000000000001");
		let read: PaymentTypes = Readable::read(&mut &bytes[..]).unwrap();
		assert_eq!(read.encode(), bytes);
		assert!(read.supports(PaymentType::FromChannelBalance));
		assert!(read.supports(PaymentType::FromFutureHtlc));
		assert!(read.supports(PaymentType::FromChannelBalanceForFutureHtlc));

		// A bit beyond the bitfield's end is not set.
		assert!(!PaymentTypes::new(&[]).supports(PaymentType::FromChannelBalance));
		let short = PaymentTypes(vec![0x01]);
		assert!(!short.supports(PaymentType::FromFutureHtlc));
	}

	#[test]
	fn payment_types_built_in_the_fewest_bytes() {
		// The types bLIP-36 needs, 128 and 130: byte 0 of 17 holds bits 128-135.
		let types = PaymentTypes::new(&[
			PaymentType::FromFutureHtlc,
			PaymentType::FromChannelBalanceForFutureHtlc,
		]);
		let mut expected = vec![0u8; 17];
		expected[0] = 0b101;
		assert_eq!(types.as_bytes(), &expected[..]);
		assert!(!types.supports(PaymentType::FromChannelBalance));
		assert_eq!(PaymentTypes::new(&[]).as_bytes(), &[] as &[u8]);
	}

	#[test]
	fn zero_rates_and_an_empty_bitfield_are_valid() {
		// eclair `LiquidityAdsSpec.scala:68-71`.
		let rates =
			WillFundRates { funding_rates: Vec::new(), payment_types: PaymentTypes::new(&[]) };
		assert_round_trip(&hex("0000 0000"), &rates);
	}

	#[test]
	fn request_funds_match_the_spec_vectors() {
		// bolts#1153 `liquidity-ads.json`: the `request_funding` of `open_channel2` (TLV `05 1e`),
		// 750,000 sats at the second rate, paid from the channel balance.
		assert_round_trip(
			&hex("00000000000b71b0 0007a120004c4b40044c004b00000000000005dc 0000"),
			&RequestFunds {
				requested_sats: 750_000,
				funding_rate: rate_2(),
				payment_details: PaymentDetails::FromChannelBalance,
			},
		);
		// eclair d.1 (`LightningMessageCodecsSpec.scala:431`): the value of `splice_init`'s TLV
		// 1339, 100,000 sats at a rate of its fixture.
		let splice_rate = FundingRate {
			min_funding_amount_sat: 100_000,
			max_funding_amount_sat: 100_000,
			funding_weight: 400,
			funding_fee_basis: 150,
			funding_fee_base_sat: 0,
			channel_creation_fee_sat: 0,
		};
		assert_round_trip(
			&hex("00000000000186a0 000186a0000186a00190009600000000 00000000 0000"),
			&RequestFunds {
				requested_sats: 100_000,
				funding_rate: splice_rate,
				payment_details: PaymentDetails::FromChannelBalance,
			},
		);
	}

	#[test]
	fn payment_details_128_and_130_match_eclair() {
		// eclair d.6 and d.7 (`LightningMessageCodecsSpec.scala:537` and `:553`): the value of
		// `open_channel2`'s TLV 1339, 500,000 sats at the first rate, for two payment hashes.
		let request = |payment_details| RequestFunds {
			requested_sats: 500_000,
			funding_rate: rate_1(),
			payment_details,
		};
		let hash_bytes = "80417c0c91deb72606958425ea1552a045a55a250e91870231b486dcb2106734d662b36d54c6d1c2a0227cdc114d12c578c25ab6ec664eebaa440d7e493eba47";
		assert_round_trip(
			&hex(&format!(
				"000000000007a120 000186a00007a1200226006400001388000003e8 8040{}",
				hash_bytes
			)),
			&request(PaymentDetails::FromFutureHtlc { payment_hashes: hashes() }),
		);
		assert_round_trip(
			&hex(&format!(
				"000000000007a120 000186a00007a1200226006400001388000003e8 8240{}",
				hash_bytes
			)),
			&request(PaymentDetails::FromChannelBalanceForFutureHtlc { payment_hashes: hashes() }),
		);
	}

	#[test]
	fn other_payment_types_are_kept() {
		// Ours (eclair has no 129 vector): type 129 with one preimage reads as unknown and is
		// written back as read. So does any other type.
		let preimage = [0x42; 32];
		let mut bytes = hex("8120");
		bytes.extend_from_slice(&preimage);
		assert_round_trip(
			&bytes,
			&PaymentDetails::Unknown { payment_type: 129, data: preimage.to_vec() },
		);
		// A type that needs a three-byte BigSize, with a value over one read chunk.
		let mut bytes = hex("fd2710 46");
		bytes.extend_from_slice(&[7u8; 70]);
		assert_round_trip(
			&bytes,
			&PaymentDetails::Unknown { payment_type: 10_000, data: vec![7u8; 70] },
		);
	}

	#[test]
	fn malformed_payment_details_are_refused() {
		// Ours: a 128 value that isn't whole hashes, a 0 with a value, and a value shorter than
		// its length.
		let mut bytes = hex("8021");
		bytes.extend_from_slice(&[0u8; 33]);
		assert_eq!(read_fails::<PaymentDetails>(&bytes), DecodeError::InvalidValue);
		assert_eq!(read_fails::<PaymentDetails>(&hex("0001 00")), DecodeError::InvalidValue);
		let mut bytes = hex("8240");
		bytes.extend_from_slice(&[0u8; 40]);
		assert_eq!(read_fails::<PaymentDetails>(&bytes), DecodeError::ShortRead);
		assert_eq!(read_fails::<PaymentDetails>(&hex("c8 05 0102")), DecodeError::ShortRead);

		// Non-minimal BigSize type and length.
		assert_eq!(read_fails::<PaymentDetails>(&hex("fd0080 00")), DecodeError::InvalidValue);
		let mut bytes = hex("80 fd0020");
		bytes.extend_from_slice(&[0u8; 32]);
		assert_eq!(read_fails::<PaymentDetails>(&bytes), DecodeError::InvalidValue);
		// Huge lengths are read against the bytes there, never allocated: a hash list and an
		// unknown value. A count of rates with nothing behind it is a short read.
		let mut bytes = hex("80 ff ffffffffffffffe0");
		bytes.extend_from_slice(&[0u8; 40]);
		assert_eq!(read_fails::<PaymentDetails>(&bytes), DecodeError::ShortRead);
		assert_eq!(
			read_fails::<PaymentDetails>(&hex("c8 ff ffffffffffffffff")),
			DecodeError::ShortRead
		);
		assert_eq!(read_fails::<WillFundRates>(&hex("ffff")), DecodeError::ShortRead);
	}

	#[test]
	fn unknown_writes_other_types_and_the_most_rates_a_count_holds() {
		// The two debug_asserts' other side: neither fires here.
		for payment_type in [1, 129, 131] {
			let _ = PaymentDetails::Unknown { payment_type, data: vec![] }.encode();
		}
		let rates = WillFundRates {
			funding_rates: vec![rate_1(); u16::MAX as usize],
			payment_types: PaymentTypes::new(&[]),
		};
		assert_eq!(rates.encode()[..2], [0xff, 0xff]);
	}

	#[test]
	#[cfg(debug_assertions)]
	#[should_panic(expected = "assertion failed")]
	fn unknown_never_writes_a_known_type() {
		let _ = PaymentDetails::Unknown { payment_type: 128, data: vec![] }.encode();
	}

	#[test]
	#[cfg(debug_assertions)]
	#[should_panic(expected = "assertion failed")]
	fn will_fund_rates_never_write_more_rates_than_their_count_holds() {
		let rates = WillFundRates {
			funding_rates: vec![rate_1(); u16::MAX as usize + 1],
			payment_types: PaymentTypes::new(&[]),
		};
		let _ = rates.encode();
	}

	#[test]
	fn payment_types_answer_only_for_their_own_bits() {
		// Only bit 129 set, in 17 bytes: neither neighbour is supported.
		let mut bytes = hex("0011 02");
		bytes.extend_from_slice(&[0u8; 16]);
		let types: PaymentTypes = Readable::read(&mut &bytes[..]).unwrap();
		assert!(!types.supports(PaymentType::FromFutureHtlc));
		assert!(!types.supports(PaymentType::FromChannelBalanceForFutureHtlc));
		assert!(!types.supports(PaymentType::FromChannelBalance));
		assert_eq!(types.encode(), bytes);
	}

	#[test]
	fn will_fund_matches_the_spec_vectors() {
		// bolts#1153 `liquidity-ads.json`: the `provide_funding` of `accept_channel2` (TLV `05 78`).
		let bytes = hex("0007a120004c4b40044c004b00000000000005dc 0022 00202ec38203f4cf37a3b377d9a55c7ae0153c643046dbdbe2ffccfb11b74420103c c57cf393f6bd534472ec08cbfbbc7268501b32f563a21cdf02a99127c4f25168249acd6509f96b2e93843c3b838ee4808c75d0a15ff71ba886fda980b8ca954f");
		let expected = WillFund {
			funding_rate: rate_2(),
			funding_script: ScriptBuf::from(hex(
				"00202ec38203f4cf37a3b377d9a55c7ae0153c643046dbdbe2ffccfb11b74420103c",
			)),
			signature: Signature::from_compact(&hex("c57cf393f6bd534472ec08cbfbbc7268501b32f563a21cdf02a99127c4f25168249acd6509f96b2e93843c3b838ee4808c75d0a15ff71ba886fda980b8ca954f")).unwrap(),
		};
		assert_round_trip(&bytes, &expected);

		// eclair d.2 (`LightningMessageCodecsSpec.scala:437`): the value of `splice_ack`'s TLV
		// 1339, with a four-byte placeholder script and the zero signature (a codec vector).
		let mut bytes = hex("000186a0000186a00190009600000000 00000000 0004 deadbeef");
		bytes.extend_from_slice(&[0u8; 64]);
		let expected = WillFund {
			funding_rate: FundingRate {
				min_funding_amount_sat: 100_000,
				max_funding_amount_sat: 100_000,
				funding_weight: 400,
				funding_fee_basis: 150,
				funding_fee_base_sat: 0,
				channel_creation_fee_sat: 0,
			},
			funding_script: ScriptBuf::from(hex("deadbeef")),
			signature: Signature::from_compact(&[0u8; 64]).unwrap(),
		};
		assert_round_trip(&bytes, &expected);
	}

	/// The fixed fee table: liquidity ads' worked example, eclair's own fee assertions, and ours.
	///
	/// EVERY LATER RELEASE MUST PASS THIS TABLE UNCHANGED. A buyer and a seller on different
	/// releases must compute the same fee to the sat, or they disagree about the channel's
	/// balances. Changing a row is a protocol change and needs Esra's go (infra
	/// `docs/notes/blip36-stage-e-design.md` §4; `blip36-rlc-fee-in-splice.md` §4).
	#[test]
	fn fees_fixed_table() {
		let spec = FundingRate {
			min_funding_amount_sat: 0,
			max_funding_amount_sat: 0,
			funding_weight: 444,
			funding_fee_basis: 22,
			funding_fee_base_sat: 233,
			channel_creation_fee_sat: 500,
		};
		let eclair = FundingRate {
			min_funding_amount_sat: 100_000,
			max_funding_amount_sat: 1_000_000,
			funding_weight: 500,
			funding_fee_basis: 100,
			funding_fee_base_sat: 10,
			channel_creation_fee_sat: 1_000,
		};
		let rate = |weight, basis, base, creation| FundingRate {
			min_funding_amount_sat: 0,
			max_funding_amount_sat: 0,
			funding_weight: weight,
			funding_fee_basis: basis,
			funding_fee_base_sat: base,
			channel_creation_fee_sat: creation,
		};
		let ours = FundingRate {
			min_funding_amount_sat: 50_000,
			max_funding_amount_sat: 2_000_000,
			funding_weight: 668,
			funding_fee_basis: 50,
			funding_fee_base_sat: 0,
			channel_creation_fee_sat: 0,
		};
		let max = rate(u16::MAX, u16::MAX, u32::MAX, u32::MAX);
		let money = rate(0, u16::MAX, 0, 0);
		const MAX_MONEY: u64 = 2_100_000_000_000_000;

		// (row, rate, feerate, requested, contributed, creation, mining, service, total)
		let table: [(u32, FundingRate, u32, u64, u64, bool, u64, u64, u64); 13] = [
			// 1: liquidity ads' example ("Computing liquidity fees"), a channel creation.
			(1, spec, 2_500, 1_000_000, 1_100_000, true, 1_110, 2_933, 4_043),
			// 2: the same rate on an existing channel.
			(2, spec, 2_500, 1_000_000, 1_100_000, false, 1_110, 2_433, 3_543),
			// 3-7: eclair `LiquidityAdsSpec.scala:34-38` (5 and 10 sat/vB are 1,250 and 2,500).
			(3, eclair, 1_250, 500_000, 500_000, false, 625, 5_010, 5_635),
			(4, eclair, 1_250, 500_000, 600_000, false, 625, 5_010, 5_635),
			(5, eclair, 1_250, 500_000, 600_000, true, 625, 6_010, 6_635),
			(6, eclair, 1_250, 500_000, 400_000, false, 625, 4_010, 4_635),
			(7, eclair, 2_500, 500_000, 500_000, false, 1_250, 5_010, 6_260),
			// 8: the seller adds nothing.
			(8, eclair, 1_250, 500_000, 0, false, 625, 10, 635),
			// 9: both parts floor to 0.
			(9, rate(1, 1, 0, 0), 999, 9_999, 9_999, false, 0, 0, 0),
			// 10: each part floors on its own.
			(10, rate(333, 3, 7, 0), 1_001, 10_001, 10_001, false, 333, 10, 343),
			// 11: the provider's rate (design §9, option A) at the floor feerate.
			(11, ours, 253, 100_000, 200_000, false, 169, 500, 669),
			// 12: every field at its maximum.
			(
				12,
				max,
				u32::MAX,
				u32::MAX as u64,
				u32::MAX as u64,
				true,
				281_470_681_677,
				36_737_002_757,
				318_207_684_434,
			),
			// 13: 21 million bitcoin, no overflow.
			(
				13,
				money,
				0,
				MAX_MONEY,
				MAX_MONEY,
				false,
				0,
				13_762_350_000_000_000,
				13_762_350_000_000_000,
			),
		];
		for (row, rate, feerate, requested, contributed, creation, mining, service, total) in table
		{
			let fees = fees(&rate, feerate, requested, contributed, creation)
				.unwrap_or_else(|()| panic!("row {}: an error", row));
			assert_eq!(
				(fees.mining_sat(), fees.service_sat(), fees.total_sat()),
				(mining, service, total),
				"row {}",
				row
			);
		}

		// 14-16: above 21 million bitcoin, an error: the request alone, the contribution alone,
		// both at the top of their width.
		assert_eq!(fees(&money, 0, MAX_MONEY + 1, 1, false), Err(()), "row 14");
		assert_eq!(fees(&money, 0, 1, MAX_MONEY + 1, false), Err(()), "row 15");
		assert_eq!(fees(&money, 0, u64::MAX, u64::MAX, false), Err(()), "row 16");

		// 17: catches rounding the sum once instead of each part on its own, with ordinary
		// values. The parts are 333.666 (mining) and 3.9999 + 7 (service): each rounded down
		// they total 343; their sum, 344.67, rounded down once would be 344.
		let row_17 = fees(&rate(333, 3, 7, 0), 1_002, 13_333, 13_333, false).unwrap();
		assert_eq!(
			(row_17.mining_sat(), row_17.service_sat(), row_17.total_sat()),
			(333, 10, 343),
			"row 17"
		);
	}

	// The node key of bolts#1153's `liquidity-ads.json`, which eclair's tests also use.
	fn spec_node_secret() -> SecretKey {
		SecretKey::from_slice(&hex(
			"57ac961f1b80ebfb610037bf9c96c6333699bde42257919a53974811c34649e3",
		))
		.unwrap()
	}

	#[test]
	fn purchase_signatures_match_the_spec_vectors() {
		// Each published `will_fund` signature, reproduced byte for byte: the signer builds the
		// digest from the rate and the script and signs deterministically.
		let secp_ctx = Secp256k1::new();
		let secret = spec_node_secret();
		let node_id = PublicKey::from_secret_key(&secp_ctx, &secret);
		assert_eq!(
			node_id.serialize().to_vec(),
			hex("03ca9b880627d2d4e3b33164f66946349f820d26aa9572fe0e525e534850cbd413")
		);
		let eclair_rate = FundingRate {
			min_funding_amount_sat: 100_000,
			max_funding_amount_sat: 1_000_000,
			funding_weight: 500,
			funding_fee_basis: 100,
			funding_fee_base_sat: 10,
			channel_creation_fee_sat: 1_000,
		};
		let vectors = [
			// bolts#1153 `liquidity-ads.json`, `accept_channel2`'s `provide_funding`.
			(
				rate_2(),
				"00202ec38203f4cf37a3b377d9a55c7ae0153c643046dbdbe2ffccfb11b74420103c",
				"c57cf393f6bd534472ec08cbfbbc7268501b32f563a21cdf02a99127c4f25168249acd6509f96b2e93843c3b838ee4808c75d0a15ff71ba886fda980b8ca954f",
			),
			// eclair `LiquidityAdsSpec.scala:44-46`.
			(
				eclair_rate,
				"00202395c9c52c02ca069f1d56a3c6124bf8b152a617328c76e6b31f83ace370c2ff",
				"a53106bd20027b0215480ff0b06b2bf9324bb257c2a0e74c2604ec347493f90d3a975d56a68b21a6cc48d6763d96f70e1d630dd1720cf6b7314d4304050fe265",
			),
			// eclair d.6 and d.7 (`LightningMessageCodecsSpec.scala:537`, `:553`): the
			// signature in their `acceptBin`.
			(
				rate_1(),
				"00202ec38203f4cf37a3b377d9a55c7ae0153c643046dbdbe2ffccfb11b74420103c",
				"035875ad2279190f6bfcc75a8bdccafeddfc2700a03587e3621114bf43b60d2c0de977ba0337b163d320471720a683ae211bea07742a2c4204dd5eb0bda75135",
			),
		];
		for (rate, script, signature) in vectors {
			let script = ScriptBuf::from(hex(script));
			let signature = Signature::from_compact(&hex(signature)).unwrap();
			assert_eq!(sign_purchase(&secp_ctx, &secret, &rate, &script), signature);
			let will_fund =
				WillFund { funding_rate: rate, funding_script: script.clone(), signature };
			assert!(will_fund.verify(&secp_ctx, &node_id, &will_fund.funding_rate, &script));
		}
	}

	#[test]
	fn keys_manager_signs_purchases_with_its_node_key() {
		use crate::sign::{KeysManager, NodeSigner, Recipient};
		let secp_ctx = Secp256k1::new();
		let keys = KeysManager::new(&[42; 32], 0, 0, true);
		let node_id = keys.get_node_id(Recipient::Node).unwrap();
		let script = ScriptBuf::from(hex(
			"00202ec38203f4cf37a3b377d9a55c7ae0153c643046dbdbe2ffccfb11b74420103c",
		));
		let signature = keys.sign_liquidity_ads_purchase(&rate_1(), &script).unwrap();
		let will_fund =
			WillFund { funding_rate: rate_1(), funding_script: script.clone(), signature };
		assert!(will_fund.verify(&secp_ctx, &node_id, &rate_1(), &script));
		// Signed over another rate or script, it doesn't verify for this one.
		let other = WillFund { funding_rate: rate_2(), ..will_fund.clone() };
		assert!(!other.verify(&secp_ctx, &node_id, &rate_2(), &script));
		let other_script = ScriptBuf::from(hex("0014aabbccddeeff00112233445566778899aabbccdd"));
		let other = WillFund { funding_script: other_script.clone(), ..will_fund.clone() };
		assert!(!other.verify(&secp_ctx, &node_id, &rate_1(), &other_script));
	}

	#[test]
	fn verify_refuses_what_is_not_the_sellers() {
		let secp_ctx = Secp256k1::new();
		let secret = spec_node_secret();
		let node_id = PublicKey::from_secret_key(&secp_ctx, &secret);
		let script = ScriptBuf::from(hex(
			"00202ec38203f4cf37a3b377d9a55c7ae0153c643046dbdbe2ffccfb11b74420103c",
		));
		let good = WillFund {
			funding_rate: rate_2(),
			funding_script: script.clone(),
			signature: sign_purchase(&secp_ctx, &secret, &rate_2(), &script),
		};
		assert!(good.verify(&secp_ctx, &node_id, &rate_2(), &script));
		// Validly signed by the seller, but not at the rate the buyer requested.
		assert!(!good.verify(&secp_ctx, &node_id, &rate_1(), &script));

		// Another key's node id.
		let other_id =
			PublicKey::from_secret_key(&secp_ctx, &SecretKey::from_slice(&[7; 32]).unwrap());
		assert!(!good.verify(&secp_ctx, &other_id, &rate_2(), &script));
		// Not the script the buyer expects, even though the signature covers the one sent.
		let expected = ScriptBuf::from(hex("deadbeef"));
		assert!(!good.verify(&secp_ctx, &node_id, &rate_2(), &expected));
		// Another rate than the one signed.
		let changed_rate = WillFund { funding_rate: rate_1(), ..good.clone() };
		assert!(!changed_rate.verify(&secp_ctx, &node_id, &rate_1(), &script));
		// eclair d.2's zero signature parses, and doesn't verify.
		let zero =
			WillFund { signature: Signature::from_compact(&[0u8; 64]).unwrap(), ..good.clone() };
		assert!(!zero.verify(&secp_ctx, &node_id, &rate_2(), &script));

		// The same signature in its high-S form (s replaced by n - s) is refused.
		const ORDER: [u8; 32] = [
			0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
			0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c,
			0xd0, 0x36, 0x41, 0x41,
		];
		let mut compact = good.signature.serialize_compact();
		let mut borrow = 0i16;
		for i in (0..32).rev() {
			let difference = ORDER[i] as i16 - compact[32 + i] as i16 - borrow;
			borrow = if difference < 0 { 1 } else { 0 };
			compact[32 + i] = (difference + 256 * borrow) as u8;
		}
		let mut high_s = Signature::from_compact(&compact).unwrap();
		let high = WillFund { signature: high_s, ..good.clone() };
		assert!(!high.verify(&secp_ctx, &node_id, &rate_2(), &script));
		high_s.normalize_s();
		assert_eq!(high_s, good.signature);
	}

	#[test]
	fn phantom_keys_manager_signs_purchases_with_its_node_key() {
		// A phantom node sells under its own node id; the phantom key is shared by several nodes
		// and is never a seller's.
		use crate::sign::{NodeSigner, PhantomKeysManager, Recipient};
		let secp_ctx = Secp256k1::new();
		let keys = PhantomKeysManager::new(&[42; 32], 0, 0, &[43; 32], true);
		let node_id = keys.get_node_id(Recipient::Node).unwrap();
		let phantom_id = keys.get_node_id(Recipient::PhantomNode).unwrap();
		assert_ne!(node_id, phantom_id);
		let script = ScriptBuf::from(hex(
			"00202ec38203f4cf37a3b377d9a55c7ae0153c643046dbdbe2ffccfb11b74420103c",
		));
		let signature = keys.sign_liquidity_ads_purchase(&rate_1(), &script).unwrap();
		let will_fund =
			WillFund { funding_rate: rate_1(), funding_script: script.clone(), signature };
		assert!(will_fund.verify(&secp_ctx, &node_id, &rate_1(), &script));
		assert!(!will_fund.verify(&secp_ctx, &phantom_id, &rate_1(), &script));
	}

	#[test]
	fn can_buy_boundary() {
		// The provider's rate at 253 sat/kw for 100,000 sats: a 669 sat fee (fees_fixed_table).
		let fee_sat = 669;
		let share_sat = 150;
		for reserve_sat in [3_000u64, 0] {
			let needed_msat = (share_sat + fee_sat + reserve_sat) * 1000;
			assert!(can_buy(needed_msat, fee_sat, share_sat, reserve_sat), "exact, {reserve_sat}");
			assert!(!can_buy(needed_msat - 1, fee_sat, share_sat, reserve_sat), "1 msat short");
			assert!(!can_buy(needed_msat - 1000, fee_sat, share_sat, reserve_sat), "1 sat short");
			assert!(can_buy(needed_msat + 1000, fee_sat, share_sat, reserve_sat), "1 sat over");
		}
		// The fee is in sats: the same number read as msat would be enough, as sats it isn't.
		assert!(!can_buy(669_999, 669, 0, 1));
		assert!(can_buy(670_000, 669, 0, 1));
		// Nothing to pay: any balance, even zero, is enough.
		assert!(can_buy(0, 0, 0, 0));
	}

	#[test]
	fn can_buy_overflow_is_false() {
		assert!(!can_buy(u64::MAX, u64::MAX, 1, 0));
		assert!(!can_buy(u64::MAX, 1, u64::MAX, 0));
		assert!(!can_buy(u64::MAX, 0, 1, u64::MAX));
		// The sum fits, its msat don't.
		assert!(!can_buy(u64::MAX, u64::MAX / 1000 + 1, 0, 0));
		// The largest sum whose msat fit.
		assert!(can_buy(u64::MAX, u64::MAX / 1000, 0, 0));
	}

	#[test]
	fn splice_reserve_at_its_edges() {
		// 1% of the value, rounded down.
		assert_eq!(splice_reserve_sat(300_000, 354, false), Some(3_000));
		assert_eq!(splice_reserve_sat(300_099, 354, false), Some(3_000));
		assert_eq!(splice_reserve_sat(300_100, 354, false), Some(3_001));
		// The dust limit is the floor.
		assert_eq!(splice_reserve_sat(35_400, 354, false), Some(354));
		assert_eq!(splice_reserve_sat(35_499, 354, false), Some(354));
		assert_eq!(splice_reserve_sat(35_500, 354, false), Some(355));
		assert_eq!(splice_reserve_sat(10_000, 354, false), Some(354));
		// A zero-reserve channel stays zero.
		assert_eq!(splice_reserve_sat(300_000, 354, true), Some(0));
		// At the dust limit, and below it.
		assert_eq!(splice_reserve_sat(354, 354, false), Some(354));
		assert_eq!(splice_reserve_sat(353, 354, false), None);
		assert_eq!(splice_reserve_sat(353, 354, true), None);
		// The two post-splice values a purchase sees: channel + requested, and the larger actual
		// value when the seller adds more. The larger value gives the larger reserve.
		let channel_sat = 1_000_000;
		let requested_sat = 2_000_000;
		assert_eq!(splice_reserve_sat(channel_sat + requested_sat, 354, false), Some(30_000));
		assert_eq!(
			splice_reserve_sat(channel_sat + requested_sat + 500_000, 354, false),
			Some(35_000)
		);
	}

	// A request at the provider's rate of `fees_fixed_table` row 11, paid by `payment_details`.
	fn purchase_request(payment_details: PaymentDetails) -> RequestFunds {
		RequestFunds {
			requested_sats: 100_000,
			funding_rate: FundingRate {
				min_funding_amount_sat: 50_000,
				max_funding_amount_sat: 2_000_000,
				funding_weight: 668,
				funding_fee_basis: 50,
				funding_fee_base_sat: 0,
				channel_creation_fee_sat: 0,
			},
			payment_details,
		}
	}

	#[test]
	fn liquidity_purchase_fee_is_fees_on_the_wire_values() {
		// Row 11 of the fixed table: 100,000 sats requested, 200,000 added, at 253 sat/kw. The
		// fee counts the 100,000 requested, not the 200,000 added: 669 sats.
		let request = purchase_request(PaymentDetails::FromFutureHtlc { payment_hashes: hashes() });
		for is_buyer in [true, false] {
			let purchase = LiquidityPurchase::new(is_buyer, request.clone(), 200_000, 253).unwrap();
			assert_eq!(
				purchase.fees(),
				fees(&request.funding_rate, 253, 100_000, 200_000, false).unwrap()
			);
			assert_eq!((purchase.fees().mining_sat(), purchase.fees().service_sat()), (169, 500));
			assert_eq!(purchase.fees().total_sat(), 669);
			assert_eq!(purchase.is_buyer(), is_buyer);
			assert_eq!(purchase.request(), &request);
			assert_eq!(purchase.seller_contribution_sats(), 200_000);
			assert_eq!(purchase.funding_feerate_per_kw(), 253);
		}
		// Less than requested: the amount added is counted.
		let smaller = LiquidityPurchase::new(false, request.clone(), 60_000, 253).unwrap();
		assert_eq!(smaller.fees().service_sat(), 300);
		// What `fees` refuses, and a fee whose msat would not fit an i64 (row 13's).
		assert_eq!(LiquidityPurchase::new(true, request.clone(), MAX_MONEY_SAT + 1, 253), Err(()));
		let money = RequestFunds {
			requested_sats: MAX_MONEY_SAT,
			funding_rate: FundingRate { funding_fee_basis: u16::MAX, ..request.funding_rate },
			..request.clone()
		};
		assert_eq!(LiquidityPurchase::new(true, money, MAX_MONEY_SAT, 0), Err(()));
	}

	const MAX_MONEY_SAT: u64 = 2_100_000_000_000_000;

	#[test]
	fn liquidity_purchase_fee_shift_by_type_and_side() {
		// 669 sats, as above. Types 0 and 130 move it from the buyer to the seller in the
		// funding; 128 takes it from the payments relayed later, and 129 (read as an unknown
		// type) is never sold, so neither moves anything.
		let cases = [
			(PaymentDetails::FromChannelBalance, 669_000),
			(PaymentDetails::FromChannelBalanceForFutureHtlc { payment_hashes: hashes() }, 669_000),
			(PaymentDetails::FromFutureHtlc { payment_hashes: hashes() }, 0),
			(PaymentDetails::Unknown { payment_type: 129, data: vec![] }, 0),
		];
		for (payment_details, seller_gets_msat) in cases {
			let request = purchase_request(payment_details);
			let buyer = LiquidityPurchase::new(true, request.clone(), 200_000, 253).unwrap();
			let seller = LiquidityPurchase::new(false, request.clone(), 200_000, 253).unwrap();
			let payment_type = request.payment_details.payment_type();
			assert_eq!(buyer.fee_shift_msat(), -seller_gets_msat, "type {}", payment_type);
			assert_eq!(seller.fee_shift_msat(), seller_gets_msat, "type {}", payment_type);
		}
	}

	#[test]
	fn liquidity_purchase_round_trips_and_refuses_a_fee_that_overflows() {
		// G2: a record is written with its fee and read back equal, for both sides and every
		// payment type. A record whose written fee would overflow is not read; one whose fee
		// is not the one its fields give is kept (`liquidity_purchase_keeps_the_stored_fee`).
		let types = [
			PaymentDetails::FromChannelBalance,
			PaymentDetails::FromChannelBalanceForFutureHtlc { payment_hashes: hashes() },
			PaymentDetails::FromFutureHtlc { payment_hashes: hashes() },
		];
		for payment_details in types {
			for is_buyer in [true, false] {
				let request = purchase_request(payment_details.clone());
				let purchase = LiquidityPurchase::new(is_buyer, request, 200_000, 253).unwrap();
				assert_round_trip(&purchase.encode(), &purchase);
			}
		}
		let request = purchase_request(PaymentDetails::FromFutureHtlc { payment_hashes: hashes() });
		let purchase = LiquidityPurchase::new(false, request.clone(), 200_000, 253).unwrap();
		let write = |mining_sat: u64, service_sat: u64, seller_contribution_sats: u64| {
			let mut bytes = Vec::new();
			let mut write_fields = |w: &mut Vec<u8>| -> Result<(), io::Error> {
				write_tlv_fields!(w, {
					(0, false, required),
					(2, request, required),
					(4, seller_contribution_sats, required),
					(6, 253u32, required),
					(8, mining_sat, required),
					(10, service_sat, required),
				});
				Ok(())
			};
			write_fields(&mut bytes).unwrap();
			bytes
		};
		assert_eq!(write(169, 500, 200_000), purchase.encode());
		// A fee that would overflow `total_sat` or `fee_shift_msat` is refused on read.
		for (mining_sat, service_sat) in [(u64::MAX, 1), (i64::MAX as u64 / 1000 + 1, 0)] {
			let bytes = write(mining_sat, service_sat, 200_000);
			assert_eq!(read_fails::<LiquidityPurchase>(&bytes), DecodeError::InvalidValue);
		}
	}

	#[test]
	fn liquidity_purchase_keeps_the_stored_fee() {
		// G2 follow-up (Esra, 2026-12-08: "Keep the stored fee"): a record is rebuilt with the
		// fee it was stored with, not the fee computed again, so a later change to `fees` or
		// to the bounds of `new` can't refuse a stored channel or move its balances. Only a fee
		// whose arithmetic would overflow is refused. `Readable` adds a debug assertion that
		// the two agree (`liquidity_purchase_read_asserts_the_recomputed_fee_in_debug`).
		let request = purchase_request(PaymentDetails::FromChannelBalance);
		let other = Fees { mining_sat: 170, service_sat: 501 };
		for is_buyer in [true, false] {
			let kept =
				LiquidityPurchase::from_stored(is_buyer, request.clone(), 200_000, 253, other)
					.unwrap();
			assert_eq!(kept.fees(), other);
			assert_eq!(kept.fee_shift_msat(), if is_buyer { -671_000 } else { 671_000 });
		}
		// Fields `new` refuses today are kept too: the record is what was agreed.
		let too_much = LiquidityPurchase::from_stored(
			false,
			request.clone(),
			MAX_MONEY_SAT + 1,
			253,
			Fees { mining_sat: 169, service_sat: 500 },
		);
		assert!(too_much.is_ok());
		assert!(LiquidityPurchase::new(false, request.clone(), MAX_MONEY_SAT + 1, 253).is_err());
		// The largest fee whose msat total fits an `i64` is kept; one sat more is refused, as is
		// a sum that overflows a `u64`.
		let max_sat = i64::MAX as u64 / 1000;
		for (fees, kept) in [
			(Fees { mining_sat: max_sat - 1, service_sat: 1 }, true),
			(Fees { mining_sat: max_sat, service_sat: 1 }, false),
			(Fees { mining_sat: u64::MAX, service_sat: 1 }, false),
		] {
			let read = LiquidityPurchase::from_stored(true, request.clone(), 200_000, 253, fees);
			assert_eq!(read.is_ok(), kept, "{:?}", fees);
			if let Ok(read) = read {
				assert_eq!(read.fee_shift_msat(), -((max_sat * 1000) as i64));
			}
		}
	}

	#[test]
	fn liquidity_purchase_read_keeps_a_stored_fee_not_its_own() {
		// Through the real reader: a record whose stored fee is not the one `new` computes from
		// its fields is read back with the stored fee (the debug assertion is turned off here,
		// so the test also runs in debug builds).
		let request = purchase_request(PaymentDetails::FromChannelBalance);
		for (is_buyer, shift_msat) in [(true, -670_000), (false, 670_000)] {
			let mut bytes = Vec::new();
			let write_fields = |w: &mut Vec<u8>| -> Result<(), io::Error> {
				write_tlv_fields!(w, {
					(0, is_buyer, required),
					(2, request, required),
					(4, 200_000u64, required),
					(6, 253u32, required),
					(8, 169u64, required),
					(10, 501u64, required),
				});
				Ok(())
			};
			write_fields(&mut bytes).unwrap();
			let _check_off = test_switches::turn_off_stored_fee_check();
			let read = LiquidityPurchase::read(&mut &bytes[..]).unwrap();
			assert_eq!(read.fees(), Fees { mining_sat: 169, service_sat: 501 });
			assert_eq!(read.fee_shift_msat(), shift_msat);
			assert_eq!(read.encode(), bytes);
		}
	}

	#[test]
	#[cfg(debug_assertions)]
	#[should_panic(expected = "a stored liquidity fee is not the one `new` computes")]
	fn liquidity_purchase_read_asserts_the_recomputed_fee_in_debug() {
		let request = purchase_request(PaymentDetails::FromChannelBalance);
		let mut bytes = Vec::new();
		let write_fields = |w: &mut Vec<u8>| -> Result<(), io::Error> {
			write_tlv_fields!(w, {
				(0, false, required),
				(2, request, required),
				(4, 200_000u64, required),
				(6, 253u32, required),
				(8, 169u64, required),
				(10, 501u64, required),
			});
			Ok(())
		};
		write_fields(&mut bytes).unwrap();
		let _ = LiquidityPurchase::read(&mut &bytes[..]);
	}

	#[test]
	fn liquidity_purchase_golden_encoding() {
		// G2: the record is stored in channels, so its encoding is fixed. A buyer's record of
		// row 11 of the fixed table, paid by type 128 with one hash, written out by hand: a
		// length-prefixed TLV stream of the fields, each integer at its full width.
		let request = RequestFunds {
			payment_details: PaymentDetails::FromFutureHtlc { payment_hashes: vec![hashes()[0]] },
			..purchase_request(PaymentDetails::FromChannelBalance)
		};
		let purchase = LiquidityPurchase::new(true, request, 200_000, 253).unwrap();
		let bytes = hex("67
			 00 01 01
			 02 3e 00000000000186a0
			       0000c350 001e8480 029c 0032 00000000 00000000
			       80 20 80417c0c91deb72606958425ea1552a045a55a250e91870231b486dcb2106734
			 04 08 0000000000030d40
			 06 04 000000fd
			 08 08 00000000000000a9
			 0a 08 00000000000001f4");
		assert_round_trip(&bytes, &purchase);
	}
}
