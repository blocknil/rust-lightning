// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Tests of how much room an invoice request leaves in the onion of an async payment.

use crate::blinded_path::message::{BlindedMessagePath, MessageContext, OffersContext};
use crate::blinded_path::payment::{
	AsyncBolt12OfferContext, BlindedPaymentPath, DummyTlvs, ForwardTlvs, PaymentConstraints,
	PaymentContext, PaymentForwardNode, PaymentRelay, ReceiveTlvs,
};
use crate::ln::channelmanager::PaymentId;
use crate::ln::inbound_payment::ExpandedKey;
use crate::ln::onion_utils::set_max_path_length;
use crate::ln::outbound_payment::RecipientOnionFields;
use crate::offers::invoice_request::{InvoiceRequest, InvoiceRequestBuilder};
use crate::offers::nonce::Nonce;
use crate::offers::offer::{Offer, OfferBuilder};
use crate::offers::payer_name::PayerContact;
use crate::onion_message::dns_resolution::HumanReadableName;
use crate::prelude::*;
use crate::routing::router::{PaymentParameters, RouteParameters, DEFAULT_PAYMENT_DUMMY_HOPS};
use crate::sign::{RandomBytes, ReceiveAuthKey};
use crate::types::features::BlindedHopFeatures;
use crate::types::payment::{PaymentPreimage, PaymentSecret};
use bitcoin::constants::ChainHash;
use bitcoin::network::Network;
use bitcoin::secp256k1::{Keypair, PublicKey, Secp256k1, SecretKey};
use core::time::Duration;

fn pubkey(b: u8) -> PublicKey {
	PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[b; 32]).unwrap())
}

/// An offer for receiving async payments, with one path that starts at the server.
fn offer(network: Network) -> Offer {
	let (secp_ctx, entropy) = (Secp256k1::new(), RandomBytes::new([9; 32]));
	let path_absolute_expiry = Duration::from_secs(1_830_000_000);
	let context = MessageContext::Offers(OffersContext::StaticInvoiceRequested {
		recipient_id: pubkey(3).serialize().to_vec(),
		path_absolute_expiry,
		invoice_slot: 3,
	});
	let path = BlindedMessagePath::one_hop(
		pubkey(4),
		ReceiveAuthKey([5; 32]),
		context,
		true,
		&entropy,
		&secp_ctx,
	);
	OfferBuilder::deriving_signing_pubkey(
		pubkey(3),
		&ExpandedKey::new([7; 32]),
		Nonce::from_entropy_source(&entropy),
		&secp_ctx,
	)
	.chain_hash(ChainHash::using_genesis_block(network))
	.path(path)
	.absolute_expiry(path_absolute_expiry)
	.build()
	.unwrap()
}

/// The longest route to the server that the onion of an async payment has room for, with the hop to the
/// server, or `None` if it hasn't got room for any.
fn max_path_length(amount_msats: u64, invoice_request: &InvoiceRequest) -> Option<u8> {
	let (secp_ctx, entropy) = (Secp256k1::new(), RandomBytes::new([8; 32]));
	let payment_constraints = PaymentConstraints { max_cltv_expiry: 990_000, htlc_minimum_msat: 1 };
	let server = PaymentForwardNode {
		tlvs: ForwardTlvs {
			short_channel_id: (930_000 << 40) | (2_500 << 16) | 1,
			payment_relay: PaymentRelay {
				cltv_expiry_delta: 144,
				fee_proportional_millionths: 5000,
				fee_base_msat: 1000,
			},
			payment_constraints: payment_constraints.clone(),
			features: BlindedHopFeatures::empty(),
			next_blinding_override: None,
		},
		node_id: pubkey(4),
		htlc_maximum_msat: 100_000_000_000,
	};
	let receive_tlvs = ReceiveTlvs {
		payment_secret: PaymentSecret([6; 32]),
		payment_constraints,
		payment_context: PaymentContext::AsyncBolt12Offer(AsyncBolt12OfferContext {
			offer_nonce: Nonce::from_entropy_source(&entropy),
			payment_metadata: None,
		}),
	};
	let path = BlindedPaymentPath::new_with_dummy_hops(
		&[server],
		pubkey(3),
		&[DummyTlvs::default(); DEFAULT_PAYMENT_DUMMY_HOPS],
		ReceiveAuthKey([5; 32]),
		receive_tlvs,
		u64::MAX,
		24,
		&entropy,
		&secp_ctx,
	)
	.unwrap();
	let mut route_params = RouteParameters::from_payment_params_and_value(
		PaymentParameters::blinded(vec![path]),
		amount_msats,
	);
	set_max_path_length(
		&mut route_params,
		&RecipientOnionFields::spontaneous_empty(amount_msats),
		Some(PaymentPreimage([1; 32])),
		Some(invoice_request),
		930_100,
	)
	.ok()
	.map(|()| route_params.payment_params.max_path_length)
}

/// A name with this many characters, the @ included.
fn name(first: &str, len: usize) -> HumanReadableName {
	let domain = "a-rather-long-domain.name.example.com";
	let user = first.to_owned() + &"a".repeat(len - domain.len() - 2);
	let name = HumanReadableName::new(&user, domain).unwrap();
	assert_eq!(name.user().len() + 1 + name.domain().len(), len);
	name
}

/// [`max_path_length`] for paying `offer`, found under the first name, with or without a name of ours.
fn max_path_length_as(
	network: Network, offer: &Offer, amount_msats: u64, their_name: HumanReadableName,
	our_name: Option<HumanReadableName>,
) -> Option<u8> {
	let (secp_ctx, entropy) = (Secp256k1::new(), RandomBytes::new([1; 32]));
	let expanded_key = ExpandedKey::new([2; 32]);
	let nonce = Nonce::from_entropy_source(&entropy);
	let builder: InvoiceRequestBuilder<_> =
		offer.request_invoice(&expanded_key, nonce, &secp_ctx, PaymentId([1; 32])).unwrap().into();
	let builder = builder
		.chain_hash(ChainHash::using_genesis_block(network))
		.unwrap()
		.amount_msats(amount_msats)
		.unwrap()
		.sourced_from_human_readable_name(their_name);
	let builder = match our_name {
		Some(name) => {
			let keys = SecretKey::from_slice(&[7; 32]).unwrap();
			let keys = Keypair::from_secret_key(&secp_ctx, &keys);
			let payer = PayerContact { name, offer: offer.clone(), contact_secret: [5; 32] };
			builder.payer_contact(payer, keys)
		},
		None => builder,
	};
	max_path_length(amount_msats, &builder.build_and_sign().unwrap())
}

/// How far a payment to a recipient who is offline can go with our name in the invoice request that its
/// onion carries: for an offer whose one path starts at the server, paid by one BIP 353 name to another,
/// both with 43 characters.
///
/// If this gets less, such payments fail with a name that could be sent before.
#[test]
fn an_async_payment_with_names_reaches_the_server() {
	for (network, without_name, with_name) in [(Network::Bitcoin, 6, 2), (Network::Signet, 4, 1)] {
		let offer = offer(network);
		for amount_msats in [1_000_000, 100_000_000_000] {
			let max_length = |our_name| {
				max_path_length_as(network, &offer, amount_msats, name("b", 43), our_name)
			};
			assert!(max_length(None) >= Some(without_name));
			assert_eq!(max_length(Some(name("a", 43))), Some(with_name));
		}
	}
}

/// How many bytes the offer and both names may have together, for a payment that has only the hop to the
/// server to make. Whoever sends a name has to stay below this: nothing here leaves the name out of a
/// payment that has no room for it.
#[test]
fn an_async_payment_has_room_for_names_up_to_a_length() {
	let most = |network| {
		let offer = offer(network);
		let fits = |both_names: &usize| {
			let (ours, theirs) = (both_names / 2, both_names - both_names / 2);
			let (ours, theirs) = (Some(name("a", ours)), name("b", theirs));
			max_path_length_as(network, &offer, 100_000_000_000, theirs, ours).is_some()
		};
		offer.as_ref().len() + (80..=200).take_while(fits).last().unwrap()
	};
	assert_eq!((most(Network::Bitcoin), most(Network::Signet)), (420, 386));
}
