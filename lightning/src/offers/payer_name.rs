// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Who pays: the records of [bLIP 42] with which a payer tells the recipient of an
//! [`InvoiceRequest`] who they are.
//!
//! A payer who wants to be recognized sends three records: a contact secret both sides keep for each
//! other, the payer's BIP 353 name, and a signature of the request by the key of the offer the name
//! resolves to. The payer's offer (`invreq_payer_offer`) is neither sent nor read here.
//!
//! The signature proves that the payer has the key it names, and nothing about the name: that takes
//! resolving it, see [`PayerBip353Name`].
//!
//! [bLIP 42]: https://github.com/lightning/blips/blob/master/blip-0042.md
//! [`InvoiceRequest`]: crate::offers::invoice_request::InvoiceRequest

use crate::offers::merkle::{self, TaggedHash, TlvRecord, TlvStream};
use crate::offers::offer::Offer;
use crate::onion_message::dns_resolution::HumanReadableName;
use crate::util::ser::{BigSize, Readable, Writeable};
use bitcoin::hashes::{sha256, Hash, HashEngine};
use bitcoin::secp256k1::ecdh::shared_secret_point;
use bitcoin::secp256k1::schnorr::Signature;
use bitcoin::secp256k1::{self, Keypair, PublicKey, Secp256k1, SecretKey};

#[allow(unused_imports)]
use crate::prelude::*;

/// The record type of `invreq_contact_secret`.
const CONTACT_SECRET_TYPE: u64 = 2_000_001_729;
/// The record type of `invreq_payer_bip_353_name`.
const PAYER_NAME_TYPE: u64 = 2_000_001_733;
/// The record type of `invreq_payer_bip_353_signature`: a public key and a BIP 340 signature.
pub(super) const PAYER_NAME_SIGNATURE_TYPE: u64 = 2_000_001_735;

/// Tag for the hash function used when signing an invoice request for a payer's name.
const PAYER_NAME_SIGNATURE_TAG: &'static str =
	concat!("lightning", "invoice_request", "invreq_payer_bip_353_signature");

/// The length of a BIP 340 signature, the last part of the record of type
/// [`PAYER_NAME_SIGNATURE_TYPE`].
pub(super) const SIGNATURE_LEN: usize = 64;

/// The most bytes a payer's name may have, user and domain together, to be kept with a payment. What
/// is kept travels in the payment's onion, whose space is scarce. A longer name is left out as a
/// whole, since a shortened one is another name.
const KEPT_NAME_MAX_LEN: usize = 128;

/// The BIP 353 name a payer gave in an invoice request, and the key that signed the request for it.
///
/// The signature was valid, so the payer has the key. That the *name* is the payer's is only a claim
/// until it is resolved and the offer found there has this key as its [`offer_node_id`]: anyone can
/// sign for any name with a key of their own.
#[derive(Clone, PartialEq, Eq)]
pub struct PayerBip353Name {
	/// The name, as the payer wrote it.
	pub name: HumanReadableName,
	/// The key that signed the invoice request.
	pub offer_signing_key: PublicKey,
}

/// Who we are to the recipient of a payment, for `OptionalOfferPaymentParams::payer_contact`.
#[derive(Clone)]
pub struct PayerContact {
	/// Our BIP 353 name.
	pub name: HumanReadableName,
	/// The offer our name resolves to. It has to be one that
	/// [`ChannelManager::get_async_receive_offer`] gave out, since those are the offers whose signing
	/// key can still be derived.
	///
	/// [`ChannelManager::get_async_receive_offer`]: crate::ln::channelmanager::ChannelManager::get_async_receive_offer
	pub offer: Offer,
	/// What the recipient and we recognize each other's payments by (`invreq_contact_secret`). Whoever
	/// pays first makes it, see `ChannelManager::contact_secret`; the other uses the same one when
	/// paying back.
	pub contact_secret: [u8; 32],
}

/// The key an offer stands for, `offer_node_id` in [bLIP 42]: its `offer_issuer_id`, or if it has none,
/// the last `blinded_node_id` of its first path.
///
/// With an `offer_issuer_id` the paths' keys never count: each is known to the node the path ends at,
/// which for an offer served by another node isn't the recipient.
///
/// [bLIP 42]: https://github.com/lightning/blips/blob/master/blip-0042.md
pub fn offer_node_id(offer: &Offer) -> Option<PublicKey> {
	offer.issuer_signing_pubkey().or_else(|| {
		let path = offer.paths().first()?;
		path.blinded_hops().last().map(|hop| hop.blinded_node_id)
	})
}

/// The deterministic derivation of a contact secret in [bLIP 42], from the key behind our offer.
///
/// [bLIP 42]: https://github.com/lightning/blips/blob/master/blip-0042.md
pub(crate) fn derive_contact_secret(our_key: &SecretKey, their_offer: &Offer) -> Option<[u8; 32]> {
	// The hash is over the compressed point. `SharedSecret` would hash the point by itself first.
	let point = shared_secret_point(&offer_node_id(their_offer)?, our_key);
	let mut engine = sha256::Hash::engine();
	engine.input(b"blip42_contact_secret");
	engine.input(&[0x02 | (point[63] & 1)]);
	engine.input(&point[..32]);
	Some(sha256::Hash::from_engine(engine).to_byte_array())
}

fn write_record_start(record_type: u64, len: usize, bytes: &mut Vec<u8>) {
	BigSize(record_type).write(bytes).unwrap();
	BigSize(len as u64).write(bytes).unwrap();
}

/// The records of a payer's name in an invoice request being built, all but the signature's 64 bytes,
/// which end them.
///
/// The signature can't be part of what the payer's keys are derived from, as it signs the payer's
/// public key. Everything before it is.
pub(super) fn records_before_signature(contact: &PayerContact, offer_key: PublicKey) -> Vec<u8> {
	let mut bytes = Vec::with_capacity(256);
	write_record_start(CONTACT_SECRET_TYPE, contact.contact_secret.len(), &mut bytes);
	contact.contact_secret.write(&mut bytes).unwrap();
	write_record_start(PAYER_NAME_TYPE, contact.name.serialized_length(), &mut bytes);
	contact.name.write(&mut bytes).unwrap();
	write_record_start(PAYER_NAME_SIGNATURE_TYPE, PUBLIC_KEY_LEN + SIGNATURE_LEN, &mut bytes);
	offer_key.write(&mut bytes).unwrap();
	bytes
}

const PUBLIC_KEY_LEN: usize = secp256k1::constants::PUBLIC_KEY_SIZE;

/// A record without what [`records_before_signature`] leaves out: the bytes of it that a payer's keys
/// are derived from.
pub(super) fn without_payer_name_signature(mut record: TlvRecord<'_>) -> TlvRecord<'_> {
	if record.r#type == PAYER_NAME_SIGNATURE_TYPE {
		let len = record.record_bytes.len().saturating_sub(SIGNATURE_LEN);
		record.record_bytes = &record.record_bytes[..len];
	}
	record
}

/// What a payer's name signature signs: the records of the invoice request, whether read from it or
/// from an invoice that repeats them, without any signature.
fn signed_message(bytes: &[u8]) -> TaggedHash {
	let records = TlvStream::new(bytes).filter(|record| {
		let in_request = matches!(record.r#type, 0..=159 | 1_000_000_000..=2_999_999_999);
		in_request && record.r#type != PAYER_NAME_SIGNATURE_TYPE
	});
	TaggedHash::from_tlv_stream(PAYER_NAME_SIGNATURE_TAG, records)
}

/// Signs the invoice request `bytes`, which have no name signature yet.
///
/// Without auxiliary randomness, so that a request has only one signature by a key: it is what lets an
/// invoice's copy of the signature be checked by verifying it.
pub(super) fn sign<T: secp256k1::Signing>(
	bytes: &[u8], keys: &Keypair, secp_ctx: &Secp256k1<T>,
) -> Signature {
	secp_ctx.sign_schnorr_no_aux_rand(signed_message(bytes).as_digest(), keys)
}

/// The value of a record in an invoice request or in an invoice's copy of one.
fn find_record(bytes: &[u8], record_type: u64) -> Option<&[u8]> {
	let mut records = TlvStream::new(bytes);
	records.find(|record| record.r#type == record_type).map(|record| record.value_bytes)
}

/// The key that signed for the payer's name, if the signature is there and valid.
fn signing_key(bytes: &[u8]) -> Option<PublicKey> {
	let record = find_record(bytes, PAYER_NAME_SIGNATURE_TYPE)?;
	if record.len() != PUBLIC_KEY_LEN + SIGNATURE_LEN {
		return None;
	}
	let (key, signature) = record.split_at(PUBLIC_KEY_LEN);
	let key = PublicKey::from_slice(key).ok()?;
	let signature = Signature::from_slice(signature).ok()?;
	merkle::verify_signature(&signature, &signed_message(bytes), key).ok()?;
	Some(key)
}

/// Whether an invoice request with these bytes may be answered or paid: one with a payer's name and no
/// signature for it, or an invalid one, "MUST" be ignored.
///
/// For what comes from a peer, not for state being read: a version without this check may have stored
/// such a request.
pub(super) fn is_name_signed_if_given(bytes: &[u8]) -> bool {
	find_record(bytes, PAYER_NAME_TYPE).is_none() || signing_key(bytes).is_some()
}

/// Whether the name signature in an invoice's copy of our invoice request is valid, if there is one.
/// Whether it should be there, and by which key, is checked with the payer's keys.
pub(super) fn is_signature_valid_if_given(bytes: &[u8]) -> bool {
	find_record(bytes, PAYER_NAME_SIGNATURE_TYPE).is_none() || signing_key(bytes).is_some()
}

/// The contact secret in an invoice request.
pub(super) fn contact_secret(bytes: &[u8]) -> Option<[u8; 32]> {
	find_record(bytes, CONTACT_SECRET_TYPE)?.try_into().ok()
}

/// The payer's name in an invoice request, to be kept with a payment. `None` as well if its signature is
/// missing or invalid, if it isn't a BIP 353 name, or if it is longer than [`KEPT_NAME_MAX_LEN`].
pub(super) fn payer_name(bytes: &[u8]) -> Option<PayerBip353Name> {
	let mut value = find_record(bytes, PAYER_NAME_TYPE)?;
	let name = HumanReadableName::read(&mut value).ok()?;
	if !value.is_empty() || name.user().len() + name.domain().len() > KEPT_NAME_MAX_LEN {
		return None;
	}
	Some(PayerBip353Name { name, offer_signing_key: signing_key(bytes)? })
}

/// `request` with an invalid signature for the payer's name, and otherwise valid: signed again as a
/// whole, by another payer key.
#[cfg(test)]
pub(crate) fn with_invalid_name_signature(
	request: &crate::offers::invoice_request::InvoiceRequest,
) -> crate::offers::invoice_request::InvoiceRequest {
	use crate::offers::invoice_request::UnsignedInvoiceRequest;
	use crate::offers::test_utils::{payer_pubkey, payer_sign};

	let mut bytes = Vec::new();
	for record in TlvStream::new(&request.bytes) {
		match record.r#type {
			88 => {
				write_record_start(88, PUBLIC_KEY_LEN, &mut bytes);
				payer_pubkey().write(&mut bytes).unwrap();
			},
			240 => {},
			PAYER_NAME_SIGNATURE_TYPE => {
				bytes.extend_from_slice(record.record_bytes);
				*bytes.last_mut().unwrap() ^= 1;
			},
			_ => bytes.extend_from_slice(record.record_bytes),
		}
	}
	#[allow(unused_mut)]
	let mut unsigned = UnsignedInvoiceRequest::try_from(bytes).unwrap();
	unsigned.sign(payer_sign).unwrap()
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::blinded_path::message::{BlindedMessagePath, MessageContext, OffersContext};
	use crate::blinded_path::payment::{
		AsyncBolt12OfferContext, BlindedPaymentPath, PaymentConstraints, PaymentContext,
		ReceiveTlvs,
	};
	use crate::ln::channelmanager::PaymentId;
	use crate::ln::inbound_payment::ExpandedKey;
	use crate::ln::msgs::{DecodeError, InboundOnionPayload, InboundTrampolinePayload};
	use crate::offers::invoice::Bolt12Invoice;
	use crate::offers::invoice_request::{InvoiceRequest, InvoiceRequestFields};
	use crate::offers::nonce::Nonce;
	use crate::offers::offer::OfferBuilder;
	use crate::offers::test_utils::*;
	use crate::onion_message::dns_resolution::{DNSResolverMessage, DNSSECProof, DNSSECQuery};
	use crate::onion_message::offers::OffersMessage;
	use crate::sign::{KeysManager, NodeSigner, RandomBytes, ReceiveAuthKey, Recipient};
	use crate::types::payment::PaymentSecret;
	use crate::util::ser::{LengthReadable, ReadableArgs};
	use bitcoin::hex::FromHex;
	use core::str::FromStr;
	use dnssec_prover::rr::Name;

	const SECRET: [u8; 32] = [0x5c; 32];

	fn offer_keys(byte: u8) -> Keypair {
		Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[byte; 32]).unwrap())
	}

	fn contact(user: &str) -> PayerContact {
		PayerContact {
			name: HumanReadableName::new(user, "example.com").unwrap(),
			offer: OfferBuilder::new(offer_keys(7).public_key()).build().unwrap(),
			contact_secret: SECRET,
		}
	}

	const PAYMENT_ID: PaymentId = PaymentId([1; 32]);

	/// A request for an offer of `recipient_pubkey`, with our name signed by `offer_keys(7)`.
	fn request(user: Option<&str>) -> InvoiceRequest {
		let (expanded_key, secp_ctx) = (ExpandedKey::new([42; 32]), Secp256k1::new());
		let offer = OfferBuilder::new(recipient_pubkey()).amount_msats(1000).build().unwrap();
		let nonce = Nonce::from_entropy_source(&FixedEntropy {});
		let builder = offer.request_invoice(&expanded_key, nonce, &secp_ctx, PAYMENT_ID).unwrap();
		#[cfg(c_bindings)]
		let mut builder = builder;
		match user {
			None => builder.build_and_sign().unwrap(),
			#[cfg(not(c_bindings))]
			Some(user) => builder.payer_contact(contact(user), offer_keys(7)).build_and_sign().unwrap(),
			#[cfg(c_bindings)]
			Some(user) => {
				builder.payer_contact(contact(user), offer_keys(7));
				builder.build_and_sign().unwrap()
			},
		}
	}

	/// `request` with these bytes instead of its own, as a recipient or a peer could make it. The
	/// request's own signature isn't touched.
	fn with_bytes(request: &InvoiceRequest, bytes: Vec<u8>) -> InvoiceRequest {
		let mut request = request.clone();
		request.bytes = bytes;
		request
	}

	fn invoice(request: &InvoiceRequest) -> Bolt12Invoice {
		#[allow(unused_mut)]
		let mut unsigned = request
			.respond_with_no_std(payment_paths(), payment_hash(), now())
			.unwrap()
			.build()
			.unwrap();
		unsigned.sign(recipient_sign).unwrap()
	}

	fn is_ours(invoice: &Bolt12Invoice) -> bool {
		// Read again, as it is when it arrives.
		let mut bytes = Vec::new();
		invoice.write(&mut bytes).unwrap();
		let invoice = Bolt12Invoice::try_from(bytes).unwrap();
		let verified =
			invoice.verify_using_metadata(&ExpandedKey::new([42; 32]), &Secp256k1::new());
		assert!(verified.is_err() || verified == Ok(PAYMENT_ID));
		verified.is_ok()
	}

	/// The bytes of `request` with the record of this type changed, or without it.
	fn change(request: &InvoiceRequest, record_type: u64, new_value: Option<Vec<u8>>) -> Vec<u8> {
		let mut bytes = Vec::new();
		let mut found = false;
		for record in TlvStream::new(&request.bytes) {
			if record.r#type != record_type {
				bytes.extend_from_slice(record.record_bytes);
				continue;
			}
			found = true;
			if let Some(value) = &new_value {
				write_record_start(record_type, value.len(), &mut bytes);
				bytes.extend_from_slice(value);
			}
		}
		assert!(found);
		bytes
	}

	fn value(request: &InvoiceRequest, record_type: u64) -> Vec<u8> {
		TlvStream::new(&request.bytes)
			.find(|record| record.r#type == record_type)
			.map(|record| record.value_bytes.to_vec())
			.unwrap()
	}

	/// A signature record made with another key, valid for `bytes`.
	fn signature_by(bytes: &[u8], byte: u8) -> Vec<u8> {
		let keys = offer_keys(byte);
		let mut value = keys.public_key().serialize().to_vec();
		value.extend_from_slice(sign(bytes, &keys, &Secp256k1::new()).as_ref());
		value
	}

	#[test]
	fn derives_the_contact_secrets_of_the_specification() {
		let vectors = [
			(
				"lno1qgsqvgnwgcg35z6ee2h3yczraddm72xrfua9uve2rlrm9deu7xyfzrcsesp0grlulxv3jygx83h7tghy3233\
			sqd6xlcccvpar2l8jshxrtwvtcsrejlwh4vyz70s46r62vtakl4sxztqj6gxjged0wx0ly8qtrygufcsyq5agaes\
			6v605af5rr9ydnj9srneudvrmc73n7evp72tzpqcnd28puqr8a3wmcff9wfjwgk32650vl747m2ev4zsjagzucnt\
			ctlmcpc6vhmdnxlywneg5caqz0ansr45z2faxq7unegzsnyuduzys7kzyugpwcmhdqqj0h70zy92p75pseunclws\
			rwhaelvsqy9zsejcytxulndppmykcznn7y5h",
				"4ed1a01dae275f7b7ba503dbae23dddd774a8d5f64788ef7a768ed647dd0e1eb",
				"lno1qgsqvgnwgcg35z6ee2h3yczraddm72xrfua9uve2rlrm9deu7xyfzrcsesp0grlulxv3jygx83h7tghy3233\
			sqd6xlcccvpar2l8jshxrtwvtcsz4n88s74qhussxsu0vs3c4unck4yelk67zdc29ree3sztvjn7pc9qyqlcpj54\
			jnj67aa9rd2n5dhjlxyfmv3vgqymrks2nf7gnf5u200mn5qrxfrxh9d0ug43j5egklhwgyrfv3n84gyjd2aajhwq\
			xa0cc7zn37sncrwptz4uhlp523l83xpjx9dw72spzecrtex3ku3h3xpepeuend5rtmurekfmnqsq6kva9yr4k3dt\
			plku9v6qqyxr5ep6lls3hvrqyt9y7htaz9qj",
				"12afb8248c7336e6aea5fe247bc4bac5dcabfb6017bd67b32c8195a6c56b8333",
				"810641fab614f8bc1441131dc50b132fd4d1e2ccd36f84b887bbab3a6d8cc3d8",
			),
			(
				"lno1qgsqvgnwgcg35z6ee2h3yczraddm72xrfua9uve2rlrm9deu7xyfzrcsesp0grlulxv3jygx83h7tghy3233\
			sqd6xlcccvpar2l8jshxrtwvtcsrejlwh4vyz70s46r62vtakl4sxztqj6gxjged0wx0ly8qtrygufcsyq5agaes\
			6v605af5rr9ydnj9srneudvrmc73n7evp72tzpqcnd28puqr8a3wmcff9wfjwgk32650vl747m2ev4zsjagzucnt\
			ctlmcpc6vhmdnxlywneg5caqz0ansr45z2faxq7unegzsnyuduzys7kzyugpwcmhdqqj0h70zy92p75pseunclws\
			rwhaelvsqy9zsejcytxulndppmykcznn7y5h",
				"4ed1a01dae275f7b7ba503dbae23dddd774a8d5f64788ef7a768ed647dd0e1eb",
				"lno1qgsqvgnwgcg35z6ee2h3yczraddm72xrfua9uve2rlrm9deu7xyfzrcsesp0grlulxv3jygx83h7tghy3233\
			sqd6xlcccvpar2l8jshxrtwvtcsz4n88s74qhussxsu0vs3c4unck4yelk67zdc29ree3sztvjn7pc9qyqlcpj54\
			jnj67aa9rd2n5dhjlxyfmv3vgqymrks2nf7gnf5u200mn5qrxfrxh9d0ug43j5egklhwgyrfv3n84gyjd2aajhwq\
			xa0cc7zn37sncrwptz4uhlp523l83xpjx9dw72spzecrtex3ku3h3xpepeuend5rtmurekfmnqsq6kva9yr4k3dt\
			plku9v6qqyxr5ep6lls3hvrqyt9y7htaz9qjzcssy065ctv38c5h03lu0hlvq2t4p5fg6u668y6pmzcg64hmdm05\
			0jxx",
				"bcaafa8ed73da11437ce58c7b3458567a870168c0da325a40292fed126b97845",
				"4e0aa72cc42eae9f8dc7c6d2975bbe655683ada2e9abfdfe9f299d391ed9736c",
			),
		];
		for (alice, alice_key, bob, bob_key, secret) in vectors {
			let (alice, bob) = (Offer::from_str(alice).unwrap(), Offer::from_str(bob).unwrap());
			let secret = <[u8; 32]>::from_hex(secret).unwrap();
			let key = |hex: &str| SecretKey::from_str(hex).unwrap();
			assert!(derive_contact_secret(&key(alice_key), &bob) == Some(secret));
			assert!(derive_contact_secret(&key(bob_key), &alice) == Some(secret));
		}
	}

	/// The request lightning-kmp has in its tests, with a name and its signature
	/// (`OfferTypesTestsCommon.kt`).
	#[test]
	fn reads_a_name_signed_by_lightning_kmp() {
		let encoded = "lnr1qqs2xatpv5dg977k3wwzgdv473dfhwm2jp5qscyyj7zzm6cwy3vg6cgkyypsmuhrtwfzm85mht4a3vcp0yrl\
			gua3u3m5uqpc6kf7nqjz6v70qw2jqy49sggrsehtg7l3jphg6z9mymtz7vrun08h7y40nr3cfqytdswkmax83nc0\
			qs9agk3m5459qfcj566q2hjmla5vvguasm8rvgch64had2gxkqttpzvx360kyvyav4l0gvxlqd5rmjm99shhyazv\
			t26qzn7t4g4g2cfgmlnhxkdvzg8l9dmwedtfcdlvjzgv5485hyemqxrwuj82ksamgrsh4axcwu9ya8l8wdv6c5gs\
			wurgdajku6tcppskx6twwyhxxml7wu6e43mpqgjyrc6tvlnz8j96sfh0redhhykftsmu88mtqnlkk79uz5lwjhuj\
			n7tyga42vxqfw3qhrc338p694334cktpw5fkkl26xale4uhslhh2aq4cjrfdxp279m44q3k96ly54m6lquwqm9nd\
			fffwyc8ru53d6djq";
		let bytes: Vec<u8> =
			bech32::primitives::decode::CheckedHrpstring::new::<bech32::NoChecksum>(encoded)
				.unwrap()
				.byte_iter()
				.collect();
		let request = InvoiceRequest::try_from(bytes).unwrap();
		assert!(request.is_payer_name_signed_if_given());

		let payer = payer_name(&request.bytes).unwrap();
		assert_eq!((payer.name.user(), payer.name.domain()), ("phoenix", "acinq.co"));
		let key = "2eb661efb156b9fd7f4b8cf3b13cd6ed809d18cf6a38b593ff8d8ec9be2a4db5";
		let key = SecretKey::from_str(key).unwrap();
		assert_eq!(payer.offer_signing_key, PublicKey::from_secret_key(&Secp256k1::new(), &key));
		let secret = "ff2b76ecb569c37ec9090ca54f4b933b0186ee48eab43bb40e17af4d8770a4e9";
		assert_eq!(contact_secret(&request.bytes), Some(FromHex::from_hex(secret).unwrap()));
	}

	#[test]
	fn an_invoice_for_a_request_with_our_name_is_ours() {
		let request = request(Some("alice"));
		// As sent and read, all records are there, and the request's own signature covers them.
		let read = InvoiceRequest::try_from(request.bytes.clone()).unwrap();
		assert!(read.is_payer_name_signed_if_given());

		let invoice = invoice(&read);
		assert!(is_ours(&invoice));
		// What a payer proof is signed with.
		let expanded_key = ExpandedKey::new([42; 32]);
		let keys = invoice.derive_payer_signing_keys(&expanded_key, &Secp256k1::new()).unwrap();
		assert_eq!(keys.public_key(), read.payer_signing_pubkey());

		let payer = payer_name(&read.bytes).unwrap();
		assert_eq!(payer.name.user(), "alice");
		assert_eq!(payer.offer_signing_key, offer_keys(7).public_key());
	}

	/// The same request always gets the same signature, so another valid one can't be ours either.
	#[test]
	fn a_request_is_signed_in_one_way_only() {
		assert_eq!(request(Some("alice")).bytes, request(Some("alice")).bytes);
	}

	/// BOLT 12: an invoice whose copy of our request isn't exact "MUST" be rejected.
	#[test]
	fn an_invoice_with_other_payer_records_is_not_ours() {
		let request = request(Some("alice"));
		let signature = value(&request, PAYER_NAME_SIGNATURE_TYPE);
		let mut flipped = signature.clone();
		*flipped.last_mut().unwrap() ^= 1;
		let mut other_parity = signature.clone();
		other_parity[0] ^= 1;
		let without_signature = change(&request, PAYER_NAME_SIGNATURE_TYPE, None);
		let by_another_key = signature_by(&without_signature, 9);
		let longer = [&signature[..], &[0]].concat();
		let shorter = signature[..signature.len() - 1].to_vec();
		let other_name = {
			let mut name = Vec::new();
			HumanReadableName::new("mallory", "example.com").unwrap().write(&mut name).unwrap();
			name
		};

		let changed = [
			("the signature record left out", PAYER_NAME_SIGNATURE_TYPE, None),
			("an invalid signature", PAYER_NAME_SIGNATURE_TYPE, Some(flipped)),
			("a valid signature by another key", PAYER_NAME_SIGNATURE_TYPE, Some(by_another_key)),
			("the key's other parity", PAYER_NAME_SIGNATURE_TYPE, Some(other_parity)),
			("a longer record", PAYER_NAME_SIGNATURE_TYPE, Some(longer)),
			("a shorter record", PAYER_NAME_SIGNATURE_TYPE, Some(shorter)),
			("the name left out", PAYER_NAME_TYPE, None),
			("another name", PAYER_NAME_TYPE, Some(other_name)),
			("the secret left out", CONTACT_SECRET_TYPE, None),
			("another secret", CONTACT_SECRET_TYPE, Some(vec![1; 32])),
		];
		for (what, record_type, new_value) in changed {
			let changed = with_bytes(&request, change(&request, record_type, new_value));
			assert!(!is_ours(&invoice(&changed)), "accepted with {}", what);
		}

		// Nor may the records be added to a request that had none.
		let nameless = self::request(None);
		assert!(is_ours(&invoice(&nameless)));
		let bytes =
			without_signature.iter().copied().skip(nameless.bytes.len()).collect::<Vec<_>>();
		let added = with_bytes(&nameless, [&nameless.bytes[..], &bytes[..]].concat());
		assert!(!is_ours(&invoice(&added)));
	}

	#[test]
	fn a_name_needs_a_valid_signature() {
		let request = request(Some("alice"));
		let is_signed =
			|bytes: Vec<u8>| with_bytes(&request, bytes).is_payer_name_signed_if_given();
		assert!(is_signed(request.bytes.clone()));
		assert!(self::request(None).is_payer_name_signed_if_given());

		// Missing, invalid, or signed over a request that is changed afterwards.
		assert!(!is_signed(change(&request, PAYER_NAME_SIGNATURE_TYPE, None)));
		let mut flipped = value(&request, PAYER_NAME_SIGNATURE_TYPE);
		*flipped.last_mut().unwrap() ^= 1;
		assert!(!is_signed(change(&request, PAYER_NAME_SIGNATURE_TYPE, Some(flipped))));
		assert!(!is_signed(change(&request, PAYER_NAME_SIGNATURE_TYPE, Some(vec![2; 5]))));
		assert!(!is_signed(change(&request, CONTACT_SECRET_TYPE, Some(vec![1; 32]))));
		// A secret alone needs none.
		let bytes = change(&request, PAYER_NAME_SIGNATURE_TYPE, None);
		let secret_only = change(&with_bytes(&request, bytes), PAYER_NAME_TYPE, None);
		assert!(is_signed(secret_only));

		// Anybody can sign for any name with their own key. That is found out by resolving the name.
		let without_signature = change(&request, PAYER_NAME_SIGNATURE_TYPE, None);
		let by_another_key = signature_by(&without_signature, 9);
		let bytes = change(&request, PAYER_NAME_SIGNATURE_TYPE, Some(by_another_key));
		assert!(is_signed(bytes.clone()));
		let names_key = offer_node_id(&contact("alice").offer).unwrap();
		assert_ne!(payer_name(&bytes).unwrap().offer_signing_key, names_key);
		assert_eq!(payer_name(&request.bytes).unwrap().offer_signing_key, names_key);
	}

	/// An offer with a signing key stands for that key only. The last key of its path belongs to the
	/// node the path ends at, which can be another one.
	#[test]
	fn a_paths_key_does_not_stand_for_an_offer_with_a_signing_key() {
		let (secp_ctx, entropy) = (Secp256k1::new(), RandomBytes::new([3; 32]));
		let context = MessageContext::Offers(OffersContext::InvoiceRequest {
			nonce: Nonce::from_entropy_source(&entropy),
			payment_metadata: None,
		});
		let path = BlindedMessagePath::one_hop(
			offer_keys(11).public_key(),
			ReceiveAuthKey([5; 32]),
			context,
			true,
			&entropy,
			&secp_ctx,
		);
		let path_key = path.blinded_hops().last().unwrap().blinded_node_id;
		let offer = OfferBuilder::new(recipient_pubkey()).path(path.clone()).build().unwrap();
		assert_eq!(offer_node_id(&offer), Some(recipient_pubkey()));

		// Without one, it is the only key there is.
		let offer = OfferBuilder::new(recipient_pubkey())
			.path(path)
			.clear_issuer_signing_pubkey()
			.build()
			.unwrap();
		assert_eq!(offer_node_id(&offer), Some(path_key));
	}

	/// A version that didn't know the records may have stored a request with a name nobody signed for.
	/// It is read, and gives no name.
	#[test]
	fn a_stored_request_with_a_badly_signed_name_is_read_without_the_name() {
		let bytes = with_invalid_name_signature(&request(Some("alice"))).encode();
		let mut reader: &[u8] = &bytes;
		let read = InvoiceRequest::read_from_fixed_length_buffer(&mut reader).unwrap();
		assert!(!read.is_payer_name_signed_if_given());
		assert!(payer_name(&read.bytes).is_none());
	}

	#[test]
	fn a_name_too_long_to_keep_is_left_out_whole() {
		let kept = "a".repeat(KEPT_NAME_MAX_LEN - "example.com".len());
		// A label has at most 63 characters.
		let dotted = |name: &str| {
			let mut name = name.to_owned();
			name.replace_range(60..61, ".");
			name
		};
		let request = self::request(Some(&dotted(&kept)));
		assert!(payer_name(&request.bytes).is_some());
		let request = self::request(Some(&dotted(&(kept + "a"))));
		assert!(payer_name(&request.bytes).is_none());
		assert!(request.is_payer_name_signed_if_given());
	}

	/// The fields as stored with a payment: read back, readable by a version without them, and one half of a
	/// name reads as none.
	#[test]
	fn stores_the_fields_with_a_payment() {
		let request = request(Some("alice"));
		let fields = InvoiceRequestFields {
			payer_signing_pubkey: payer_pubkey(),
			quantity: None,
			payer_note_truncated: None,
			human_readable_name: Some(HumanReadableName::new("payee", "example.com").unwrap()),
			contact_secret: contact_secret(&request.bytes),
			payer_bip_353_name: payer_name(&request.bytes),
		};
		assert!(fields.contact_secret.is_some() && fields.payer_bip_353_name.is_some());
		let bytes = fields.encode();
		assert_eq!(InvoiceRequestFields::read(&mut &bytes[..]).unwrap(), fields);

		// Events are logged whole. As text, in bytes as they would be printed, and in hex.
		let shown = format!("{:?} {:#?}", fields, fields);
		let key = offer_keys(7).public_key().to_string();
		for hidden in ["alice", "payee", "92, 92", "5c5c", "97, 108", &key] {
			assert!(!shown.contains(hidden), "{} in {}", hidden, shown);
		}

		// All new types are odd, so that they can be skipped.
		let records = &bytes[1..];
		let types: Vec<u64> = TlvStream::new(records).map(|record| record.r#type).collect();
		assert_eq!(types, [0, 1, 7, 11, 13]);

		let without_key: Vec<u8> = TlvStream::new(records)
			.filter(|record| record.r#type != 13)
			.flat_map(|record| record.record_bytes.to_vec())
			.collect();
		let without_key = [&[without_key.len() as u8][..], &without_key[..]].concat();
		let read = InvoiceRequestFields::read(&mut &without_key[..]).unwrap();
		assert_eq!(read, InvoiceRequestFields { payer_bip_353_name: None, ..fields });
	}

	/// The onion of a payment, and that of one through a trampoline node, both to a blinded path of ours.
	#[test]
	fn a_payment_onion_with_a_badly_signed_name_is_not_read() {
		let secp_ctx = Secp256k1::new();
		let keys = KeysManager::new(&[6; 32], 1, 1, true);
		let entropy = RandomBytes::new([8; 32]);
		let receive_tlvs = ReceiveTlvs {
			payment_secret: PaymentSecret([6; 32]),
			payment_constraints: PaymentConstraints {
				max_cltv_expiry: 1_000_000,
				htlc_minimum_msat: 1,
			},
			payment_context: PaymentContext::AsyncBolt12Offer(AsyncBolt12OfferContext {
				offer_nonce: Nonce::from_entropy_source(&entropy),
				payment_metadata: None,
			}),
		};
		let node_id = keys.get_node_id(Recipient::Node).unwrap();
		let path = BlindedPaymentPath::one_hop(
			node_id,
			keys.get_receive_auth_key(),
			receive_tlvs,
			24,
			&entropy,
			&secp_ctx,
		)
		.unwrap();

		let payload = |request: &InvoiceRequest| {
			let mut records = Vec::new();
			let blinding_point = path.blinding_point().serialize();
			let values: [(u64, &[u8]); 6] = [
				(2, &[100]),
				(4, &[200]),
				(10, &path.blinded_hops()[0].encrypted_payload),
				(12, &blinding_point),
				(18, &[100]),
				(77_777, &request.bytes),
			];
			for (record_type, value) in values {
				write_record_start(record_type, value.len(), &mut records);
				records.extend_from_slice(value);
			}
			let mut payload = Vec::new();
			BigSize(records.len() as u64).write(&mut payload).unwrap();
			payload.extend_from_slice(&records);
			payload
		};
		let good = payload(&request(Some("alice")));
		let bad = payload(&with_invalid_name_signature(&request(Some("alice"))));
		let read = |payload: &[u8]| InboundOnionPayload::read(&mut &payload[..], (None, &keys));
		assert!(matches!(read(&good), Ok(InboundOnionPayload::BlindedReceive(_))));
		assert!(matches!(read(&bad), Err(DecodeError::InvalidValue)));
		let read =
			|payload: &[u8]| InboundTrampolinePayload::read(&mut &payload[..], (None, &keys));
		assert!(matches!(read(&good), Ok(InboundTrampolinePayload::BlindedReceive(_))));
		assert!(matches!(read(&bad), Err(DecodeError::InvalidValue)));
	}

	/// Onion messages are logged whole.
	#[test]
	fn debug_shows_no_name_and_no_secret() {
		let request = request(Some("alice"));
		let invoice = invoice(&request);
		let name = Name::try_from("alice.example.com.".to_owned()).unwrap();
		let query = DNSResolverMessage::DNSSECQuery(DNSSECQuery(name.clone()));
		let proof = DNSResolverMessage::DNSSECProof(DNSSECProof { name, proof: Vec::new() });
		assert_eq!(format!("{:?}", OffersMessage::InvoiceRequest(request)), "InvoiceRequest(..)");
		assert_eq!(format!("{:?}", OffersMessage::Invoice(invoice)), "Bolt12Invoice(..)");
		assert_eq!(format!("{:?}", query), "DNSSECQuery(DNSSECQuery(..))");
		assert_eq!(format!("{:?}", proof), "DNSSECProof(DNSSECProof(..))");
	}
}
