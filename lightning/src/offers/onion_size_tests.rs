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
use crate::offers::payer_name::{ContactSecret, PayerContact};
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

/// How far a payment to a recipient who is offline can go with our name in the invoice request that its
/// onion carries: for an offer whose one path starts at the server, paid by one BIP 353 name to another,
/// both with 30 characters before the @.
///
/// If this gets less, payments stop carrying the name that did before.
#[test]
fn an_async_payment_with_names_reaches_a_server_two_hops_away() {
	let (secp_ctx, entropy) = (Secp256k1::new(), RandomBytes::new([1; 32]));
	let expanded_key = ExpandedKey::new([2; 32]);
	let name = |first: &str| {
		HumanReadableName::new(&(first.to_owned() + &"a".repeat(29)), "example1.com").unwrap()
	};
	let offer_keys = Keypair::from_secret_key(&secp_ctx, &SecretKey::from_slice(&[7; 32]).unwrap());

	for (network, without_name, with_name) in [(Network::Bitcoin, 6, 2), (Network::Signet, 4, 1)] {
		let offer = offer(network);
		for amount_msats in [1_000_000, 100_000_000_000] {
			let build = |payer: Option<PayerContact>| {
				let nonce = Nonce::from_entropy_source(&entropy);
				let builder: InvoiceRequestBuilder<_> = offer
					.request_invoice(&expanded_key, nonce, &secp_ctx, PaymentId([1; 32]))
					.unwrap()
					.into();
				let builder = builder
					.chain_hash(ChainHash::using_genesis_block(network))
					.unwrap()
					.amount_msats(amount_msats)
					.unwrap()
					.sourced_from_human_readable_name(name("b"));
				let builder = match payer {
					Some(payer) => builder.payer_contact(payer, offer_keys),
					None => builder,
				};
				builder.build_and_sign().unwrap()
			};
			let payer = PayerContact {
				name: name("a"),
				offer: offer.clone(),
				contact_secret: ContactSecret::new([5; 32]),
			};
			let max_length = |request| max_path_length(amount_msats, &request);
			assert!(max_length(build(None)) >= Some(without_name));
			assert_eq!(max_length(build(Some(payer))), Some(with_name));
		}
	}
}
