// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Blocknil patch (LDK API): tests of [`ChannelManager::check_offered_htlc`] and
//! [`ChannelManager::received_amount_msat`], the check of an HTLC that a peer offered to send
//! without adding it to a channel (bLIP-36's `will_add_htlc`).
//!
//! Three nodes: a payer (0), a provider (1) and a wallet (2). The payer pays the wallet through
//! the provider. The offer is the `update_add_htlc` the provider has for the wallet, taken before
//! it is delivered. Each refusal is compared with what the wallet answers once that same
//! `update_add_htlc` is delivered and committed, and with what the payer then reads.
//!
//! [`ChannelManager::check_offered_htlc`]: crate::ln::channelmanager::ChannelManager::check_offered_htlc
//! [`ChannelManager::received_amount_msat`]: crate::ln::channelmanager::ChannelManager::received_amount_msat

use crate::blinded_path::payment::{
	BlindedPaymentPath, Bolt12RefundContext, DummyTlvs, PaymentConstraints, PaymentContext,
	ReceiveTlvs,
};
use crate::chain::channelmonitor::HTLC_FAIL_BACK_BUFFER;
use crate::chain::ChannelMonitorUpdateStatus;
use crate::events::Event;
use crate::ln::blinded_payment_tests::blinded_payment_path;
use crate::ln::channelmanager::{
	FailureCode, HTLCForwardInfo, HTLCSource, OfferedHtlc, OfferedHtlcFailure, PaymentId,
	PendingAddHTLCInfo, PendingHTLCInfo, MPP_TIMEOUT_TICKS,
};
use crate::ln::functional_test_utils::*;
use crate::ln::msgs::{self, BaseMessageHandler, ChannelMessageHandler};
use crate::ln::onion_utils::{self, LocalHTLCFailureReason};
use crate::ln::outbound_payment::RecipientOnionFields;
use crate::routing::router::{PaymentParameters, Route, RouteParameters};
use crate::sign::NodeSigner;
use crate::types::payment::{PaymentHash, PaymentPreimage, PaymentSecret};
use crate::util::ser::{Writeable, Writer};

use bitcoin::hashes::sha256::Hash as Sha256;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Secp256k1, SecretKey};

use crate::io;
use crate::prelude::*;

const PAYER: usize = 0;
const PROVIDER: usize = 1;
const WALLET: usize = 2;

/// The amount of the HTLCs these tests send.
const AMOUNT_MSAT: u64 = 100_000;

/// The payer, the provider and the wallet, with a channel from each to the next.
macro_rules! network {
	($nodes: ident, $chanmon_cfgs: ident) => {
		let $chanmon_cfgs = create_chanmon_cfgs(3);
		let node_cfgs = create_node_cfgs(3, &$chanmon_cfgs);
		let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &[None, None, None]);
		let $nodes = create_network(3, &node_cfgs, &node_chanmgrs);
		create_announced_chan_between_nodes(&$nodes, PAYER, PROVIDER);
		create_announced_chan_between_nodes(&$nodes, PROVIDER, WALLET);
	};
}

/// The provider's `update_add_htlc` for the wallet and the signature that commits it, not yet
/// delivered: what the provider would offer in `will_add_htlc`.
struct Offer {
	add: msgs::UpdateAddHTLC,
	commitment_signed: Vec<msgs::CommitmentSigned>,
}

fn id(nodes: &[Node<'_, '_, '_>], node: usize) -> bitcoin::secp256k1::PublicKey {
	nodes[node].node.get_our_node_id()
}

/// A route from the payer to the wallet through the provider, also when the two have a channel
/// of their own.
fn route_to_wallet(nodes: &[Node<'_, '_, '_>], amount_msat: u64) -> Route {
	let mut payment_params = PaymentParameters::from_node_id(id(nodes, WALLET), TEST_FINAL_CLTV)
		.with_bolt11_features(nodes[WALLET].node.bolt11_invoice_features())
		.unwrap();
	payment_params.previously_failed_channels = nodes[PAYER]
		.node
		.list_channels()
		.iter()
		.filter(|channel| channel.counterparty.node_id == id(nodes, WALLET))
		.filter_map(|channel| channel.short_channel_id)
		.collect();
	let route_params = RouteParameters::from_payment_params_and_value(payment_params, amount_msat);
	let route = get_route(&nodes[PAYER], &route_params).unwrap();
	assert_eq!(route.paths.len(), 1);
	assert_eq!(route.paths[0].hops.len(), 2);
	route
}

/// The payer sends one HTLC along `route` with the onion fields given, as a payment of its own.
/// Returns the onion's session key.
fn send(
	nodes: &[Node<'_, '_, '_>], route: &Route, payment_hash: PaymentHash,
	onion: RecipientOnionFields, keysend_preimage: Option<PaymentPreimage>,
) -> SecretKey {
	use crate::sign::EntropySource;
	let payer = &nodes[PAYER];
	let payment_id = PaymentId(payer.keys_manager.backing.get_secure_random_bytes());
	let session_privs = payer
		.node
		.test_add_new_pending_payment(payment_hash, onion.clone(), payment_id, route)
		.unwrap();
	payer
		.node
		.test_send_payment_internal(
			route,
			payment_hash,
			onion,
			keysend_preimage,
			payment_id,
			session_privs.clone(),
		)
		.unwrap();
	check_added_monitors(payer, 1);
	SecretKey::from_slice(&session_privs[0]).unwrap()
}

/// The provider takes the payer's HTLC and forwards it. `tamper_add` may change the payer's
/// `update_add_htlc` first, and `tamper_forward` what the provider forwards.
fn forward_with(
	nodes: &[Node<'_, '_, '_>], tamper_add: impl FnOnce(&mut msgs::UpdateAddHTLC),
	tamper_forward: impl Fn(&mut PendingHTLCInfo),
) -> Offer {
	let provider = &nodes[PROVIDER];
	let mut payer_event = SendEvent::from_node(&nodes[PAYER]);
	tamper_add(&mut payer_event.msgs[0]);
	provider.node.handle_update_add_htlc(id(nodes, PAYER), &payer_event.msgs[0]);
	do_commitment_signed_dance(provider, &nodes[PAYER], &payer_event.commitment_msg, false, false);
	provider.node.test_process_pending_update_add_htlcs();
	for (_, forwards) in provider.node.forward_htlcs.lock().unwrap().iter_mut() {
		for forward in forwards.iter_mut() {
			match forward {
				HTLCForwardInfo::AddHTLC(PendingAddHTLCInfo { ref mut forward_info, .. }) => {
					tamper_forward(forward_info)
				},
				_ => panic!("the provider forwards the HTLC"),
			}
		}
	}
	provider.node.process_pending_htlc_forwards();
	check_added_monitors(provider, 1);
	let mut provider_event = SendEvent::from_node(provider);
	assert_eq!(provider_event.node_id, id(nodes, WALLET));
	assert_eq!(provider_event.msgs.len(), 1);
	Offer { add: provider_event.msgs.remove(0), commitment_signed: provider_event.commitment_msg }
}

fn forward(nodes: &[Node<'_, '_, '_>]) -> Offer {
	forward_with(nodes, |_| {}, |_| {})
}

/// The wallet checks the offer. Whatever the answer, the check must leave the wallet as it
/// was: the same state to persist and no need to persist it, the same parts held, no event, no
/// message, no monitor update, nothing to process.
fn check_offer(
	nodes: &[Node<'_, '_, '_>], add: &msgs::UpdateAddHTLC,
) -> Result<OfferedHtlc, OfferedHtlcFailure> {
	check_offer_from(nodes, PROVIDER, add, &[])
}

/// As [`check_offer`], for an offer that `sender` makes, with the offers accepted before it.
fn check_offer_from(
	nodes: &[Node<'_, '_, '_>], sender: usize, add: &msgs::UpdateAddHTLC, accepted: &[&OfferedHtlc],
) -> Result<OfferedHtlc, OfferedHtlcFailure> {
	let wallet = &nodes[WALLET];
	wallet.node.get_and_clear_needs_persistence();
	let state = wallet.node.encode();
	let held = wallet.node.received_amount_msat(add.payment_hash);

	let result = wallet.node.check_offered_htlc(
		&id(nodes, sender),
		add.amount_msat,
		add.payment_hash,
		add.cltv_expiry,
		add.onion_routing_packet.clone(),
		add.blinding_point,
		accepted,
	);

	assert!(!wallet.node.get_and_clear_needs_persistence());
	assert!(wallet.node.encode() == state, "the check changed the wallet's state");
	assert_eq!(wallet.node.received_amount_msat(add.payment_hash), held);
	assert!(!wallet.node.needs_pending_htlc_processing());
	assert!(wallet.node.get_and_clear_pending_events().is_empty());
	assert!(wallet.node.get_and_clear_pending_msg_events().is_empty());
	check_added_monitors(wallet, 0);
	result
}

/// The provider adds the offered HTLC to the channel, and the wallet handles it.
fn add(nodes: &[Node<'_, '_, '_>], offer: &Offer) {
	let wallet = &nodes[WALLET];
	wallet.node.handle_update_add_htlc(id(nodes, PROVIDER), &offer.add);
	do_commitment_signed_dance(wallet, &nodes[PROVIDER], &offer.commitment_signed, false, false);
	while wallet.node.needs_pending_htlc_processing() {
		wallet.node.process_pending_htlc_forwards();
	}
}

/// The failure the wallet has for the one HTLC it holds from the provider, passed back to the
/// payer. Returns it with the failure code and data the payer reads.
fn take_failure(nodes: &[Node<'_, '_, '_>]) -> (OfferedHtlcFailure, u16, Vec<u8>) {
	let (payer, provider, wallet) = (&nodes[PAYER], &nodes[PROVIDER], &nodes[WALLET]);
	while wallet.node.needs_pending_htlc_processing() {
		wallet.node.process_pending_htlc_forwards();
	}
	let events = wallet.node.get_and_clear_pending_events();
	assert_eq!(events.len(), 1, "{:?}", events);
	assert!(matches!(events[0], Event::HTLCHandlingFailed { .. }), "{:?}", events);
	check_added_monitors(wallet, 1);

	let updates = get_htlc_update_msgs(wallet, &id(nodes, PROVIDER));
	assert_eq!(updates.update_fail_htlcs.len() + updates.update_fail_malformed_htlcs.len(), 1);
	let failure = if let Some(fail) = updates.update_fail_htlcs.first() {
		provider.node.handle_update_fail_htlc(id(nodes, WALLET), fail);
		OfferedHtlcFailure::Fail {
			reason: fail.reason.clone(),
			attribution_data: fail.attribution_data.clone(),
		}
	} else {
		let fail = &updates.update_fail_malformed_htlcs[0];
		provider.node.handle_update_fail_malformed_htlc(id(nodes, WALLET), fail);
		OfferedHtlcFailure::Malformed {
			sha256_of_onion: fail.sha256_of_onion,
			failure_code: fail.failure_code,
		}
	};
	do_commitment_signed_dance(provider, wallet, &updates.commitment_signed, true, false);

	let updates = get_htlc_update_msgs(provider, &id(nodes, PAYER));
	payer.node.handle_update_fail_htlc(id(nodes, PROVIDER), &updates.update_fail_htlcs[0]);
	do_commitment_signed_dance(payer, provider, &updates.commitment_signed, false, false);
	let mut read = None;
	for event in payer.node.get_and_clear_pending_events() {
		if let Event::PaymentPathFailed { error_code, error_data, .. } = event {
			assert!(read.is_none());
			read = Some((error_code.unwrap(), error_data.unwrap_or_default()));
		}
	}
	let (code, data) = read.expect("the payer reads the failure");
	(failure, code, data)
}

/// The offer is refused, with exactly what the wallet answers to the HTLC itself once it is
/// added, and the payer reads `reason` from it. Returns the refusal and the data the payer
/// read.
fn assert_refused_as_the_htlc(
	nodes: &[Node<'_, '_, '_>], offer: &Offer, reason: LocalHTLCFailureReason,
) -> (OfferedHtlcFailure, Vec<u8>) {
	let refusal = check_offer(nodes, &offer.add).unwrap_err();
	add(nodes, offer);
	let (failure, code, data) = take_failure(nodes);
	assert_eq!(refusal, failure);
	assert_eq!(code, reason.failure_code());
	(refusal, data)
}

/// The data of `incorrect_or_unknown_payment_details`: the HTLC's amount and the height.
fn payment_details_data(amount_msat: u64, height: u32) -> Vec<u8> {
	let mut data = amount_msat.to_be_bytes().to_vec();
	data.extend_from_slice(&height.to_be_bytes());
	data
}

fn wallet_height(nodes: &[Node<'_, '_, '_>]) -> u32 {
	nodes[WALLET].best_block_info().1
}

/// A payment the wallet expects, as an invoice of `AMOUNT_MSAT`.
fn invoice(nodes: &[Node<'_, '_, '_>]) -> (PaymentPreimage, PaymentHash, PaymentSecret) {
	get_payment_preimage_hash(&nodes[WALLET], Some(AMOUNT_MSAT), None)
}

fn secret_only(payment_secret: PaymentSecret) -> RecipientOnionFields {
	RecipientOnionFields::secret_only(payment_secret, AMOUNT_MSAT)
}

#[test]
fn offered_htlc_accepted_then_added_and_claimed() {
	network!(nodes, chanmon_cfgs);
	let (preimage, payment_hash, payment_secret) = invoice(&nodes);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	send(&nodes, &route, payment_hash, secret_only(payment_secret), None);
	let offer = forward(&nodes);

	let offered = check_offer(&nodes, &offer.add).unwrap();
	assert_eq!(offered.onion_amount_msat, AMOUNT_MSAT);
	assert_eq!(offered.total_msat, AMOUNT_MSAT);
	assert_eq!(offered.payment_secret, Some(payment_secret));
	assert_eq!(nodes[WALLET].node.received_amount_msat(payment_hash), None);
	// The offer is not remembered: checked again, it is accepted again.
	assert_eq!(check_offer(&nodes, &offer.add).unwrap(), offered);
	// Its secrets are not printed.
	let printed = format!("{:?}", offered);
	assert!(!printed.contains(&format!("{:?}", payment_secret)), "{}", printed);

	// The HTLC itself is accepted too.
	add(&nodes, &offer);
	expect_payment_claimable!(nodes[WALLET], payment_hash, payment_secret, AMOUNT_MSAT);
	assert_eq!(
		nodes[WALLET].node.received_amount_msat(payment_hash),
		Some((AMOUNT_MSAT, AMOUNT_MSAT, payment_secret))
	);
	claim_payment(&nodes[PAYER], &[&nodes[PROVIDER], &nodes[WALLET]], preimage);
	assert_eq!(nodes[WALLET].node.received_amount_msat(payment_hash), None);
}

fn do_unreadable_onion(tamper: impl Fn(&mut msgs::OnionPacket), reason: LocalHTLCFailureReason) {
	network!(nodes, chanmon_cfgs);
	let (_, payment_hash, payment_secret) = invoice(&nodes);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	send(&nodes, &route, payment_hash, secret_only(payment_secret), None);
	let mut offer = forward(&nodes);
	tamper(&mut offer.add.onion_routing_packet);

	let (refusal, _) = assert_refused_as_the_htlc(&nodes, &offer, reason);
	let sha256_of_onion = Sha256::hash(&offer.add.onion_routing_packet.hop_data).to_byte_array();
	assert_eq!(
		refusal,
		OfferedHtlcFailure::Malformed { sha256_of_onion, failure_code: reason.failure_code() }
	);
}

#[test]
fn offered_htlc_refused_for_its_onion_key() {
	do_unreadable_onion(
		|onion| onion.public_key = Err(bitcoin::secp256k1::Error::InvalidPublicKey),
		LocalHTLCFailureReason::InvalidOnionKey,
	);
}

#[test]
fn offered_htlc_refused_for_its_onion_version() {
	do_unreadable_onion(|onion| onion.version = 1, LocalHTLCFailureReason::InvalidOnionVersion);
}

#[test]
fn offered_htlc_refused_for_its_onion_hmac() {
	do_unreadable_onion(|onion| onion.hmac[0] ^= 1, LocalHTLCFailureReason::InvalidOnionHMAC);
}

/// A hop payload written as the bytes given.
struct RawHopData(Vec<u8>);
impl Writeable for RawHopData {
	fn write<W: Writer>(&self, writer: &mut W) -> Result<(), io::Error> {
		writer.write_all(&self.0[..])
	}
}

#[test]
fn offered_htlc_refused_for_its_final_payload() {
	network!(nodes, chanmon_cfgs);
	let (_, payment_hash, payment_secret) = invoice(&nodes);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	let fields = secret_only(payment_secret);
	let height = nodes[PAYER].best_block_info().1 + 1;
	let session_priv = send(&nodes, &route, payment_hash, fields.clone(), None);
	// The payer's onion again, with a final payload that cannot be read: a payload of one
	// byte.
	let offer = forward_with(
		&nodes,
		|add| {
			let path = &route.paths[0];
			let onion_keys =
				onion_utils::construct_onion_keys(&Secp256k1::new(), path, &session_priv);
			let (payloads, _, _) =
				onion_utils::test_build_onion_payloads(path, &fields, height, &None, None, None)
					.unwrap();
			let mut payloads: Vec<_> =
				payloads.iter().map(|payload| RawHopData(payload.encode())).collect();
			payloads[1].0[0] = 1;
			add.onion_routing_packet = onion_utils::construct_onion_packet_with_writable_hopdata(
				payloads,
				onion_keys,
				[0; 32],
				&payment_hash,
			)
			.unwrap();
		},
		|_| {},
	);

	let (refusal, _) =
		assert_refused_as_the_htlc(&nodes, &offer, LocalHTLCFailureReason::InvalidOnionPayload);
	assert!(matches!(refusal, OfferedHtlcFailure::Fail { .. }));
}

/// A payment with the secret and amount of an invoice, of which the provider forwards an HTLC
/// it changed.
fn do_forward_changed(tamper: impl Fn(&mut PendingHTLCInfo), reason: LocalHTLCFailureReason) {
	network!(nodes, chanmon_cfgs);
	let (_, payment_hash, payment_secret) = invoice(&nodes);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	send(&nodes, &route, payment_hash, secret_only(payment_secret), None);
	let offer = forward_with(&nodes, |_| {}, tamper);
	assert_refused_as_the_htlc(&nodes, &offer, reason);
}

#[test]
fn offered_htlc_refused_for_an_expiry_below_the_onions() {
	do_forward_changed(
		|forward| forward.outgoing_cltv_value -= 1,
		LocalHTLCFailureReason::FinalIncorrectCLTVExpiry,
	);
}

#[test]
fn offered_htlc_refused_for_an_amount_below_the_onions() {
	do_forward_changed(
		|forward| forward.outgoing_amt_msat -= 1,
		LocalHTLCFailureReason::FinalIncorrectHTLCAmount,
	);
}

#[test]
fn offered_htlc_refused_for_an_expiry_too_soon() {
	network!(nodes, chanmon_cfgs);
	let (_, payment_hash, payment_secret) = invoice(&nodes);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	send(&nodes, &route, payment_hash, secret_only(payment_secret), None);
	let offer = forward(&nodes);
	assert!(check_offer(&nodes, &offer.add).is_ok());

	// One block short of the bound the offer is still accepted; at the bound it is not.
	let last_height = offer.add.cltv_expiry - HTLC_FAIL_BACK_BUFFER - 2;
	connect_blocks(&nodes[WALLET], last_height - wallet_height(&nodes));
	assert!(check_offer(&nodes, &offer.add).is_ok());
	connect_blocks(&nodes[WALLET], 1);
	let (_, data) =
		assert_refused_as_the_htlc(&nodes, &offer, LocalHTLCFailureReason::PaymentClaimBuffer);
	assert_eq!(data, payment_details_data(AMOUNT_MSAT, wallet_height(&nodes)));
}

#[test]
fn offered_htlc_refused_for_a_keysend_preimage_of_another_hash() {
	network!(nodes, chanmon_cfgs);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	let fields = RecipientOnionFields::spontaneous_empty(AMOUNT_MSAT);
	send(&nodes, &route, PaymentHash([43; 32]), fields, Some(PaymentPreimage([42; 32])));
	let offer = forward(&nodes);
	assert_refused_as_the_htlc(&nodes, &offer, LocalHTLCFailureReason::InvalidKeysendPreimage);
}

#[test]
fn offered_htlc_refused_for_a_keysend_with_metadata() {
	network!(nodes, chanmon_cfgs);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	let preimage = PaymentPreimage([42; 32]);
	let payment_hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
	let mut fields = RecipientOnionFields::spontaneous_empty(AMOUNT_MSAT);
	fields.payment_metadata = Some(vec![7; 8]);
	send(&nodes, &route, payment_hash, fields, Some(preimage));
	let offer = forward(&nodes);
	let (_, data) =
		assert_refused_as_the_htlc(&nodes, &offer, LocalHTLCFailureReason::IncorrectPaymentDetails);
	assert_eq!(data, payment_details_data(AMOUNT_MSAT, wallet_height(&nodes)));
}

#[test]
fn offered_htlc_accepted_as_a_keysend() {
	network!(nodes, chanmon_cfgs);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	let preimage = PaymentPreimage([42; 32]);
	let payment_hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
	let fields = RecipientOnionFields::spontaneous_empty(AMOUNT_MSAT);
	send(&nodes, &route, payment_hash, fields, Some(preimage));
	let offer = forward(&nodes);

	let offered = check_offer(&nodes, &offer.add).unwrap();
	assert_eq!(offered.onion_amount_msat, AMOUNT_MSAT);
	assert_eq!(offered.total_msat, AMOUNT_MSAT);
	assert_eq!(offered.payment_secret, None);

	add(&nodes, &offer);
	let events = nodes[WALLET].node.get_and_clear_pending_events();
	assert_eq!(events.len(), 1);
	assert!(matches!(events[0], Event::PaymentClaimable { .. }));
	// A payment with no secret is not one `received_amount_msat` reports.
	assert_eq!(nodes[WALLET].node.received_amount_msat(payment_hash), None);
	claim_payment(&nodes[PAYER], &[&nodes[PROVIDER], &nodes[WALLET]], preimage);
}

#[test]
fn offered_htlc_refused_without_a_payment_secret() {
	network!(nodes, chanmon_cfgs);
	let (_, payment_hash, _) = invoice(&nodes);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	send(&nodes, &route, payment_hash, RecipientOnionFields::spontaneous_empty(AMOUNT_MSAT), None);
	let offer = forward(&nodes);
	assert_refused_as_the_htlc(&nodes, &offer, LocalHTLCFailureReason::PaymentSecretRequired);
}

#[test]
fn offered_htlc_refused_for_a_payment_secret_that_is_not_ours() {
	network!(nodes, chanmon_cfgs);
	let (_, payment_hash, _) = invoice(&nodes);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	send(&nodes, &route, payment_hash, secret_only(PaymentSecret([7; 32])), None);
	let offer = forward(&nodes);
	let (_, data) =
		assert_refused_as_the_htlc(&nodes, &offer, LocalHTLCFailureReason::IncorrectPaymentDetails);
	assert_eq!(data, payment_details_data(AMOUNT_MSAT, wallet_height(&nodes)));
}

#[test]
fn offered_htlc_refused_for_a_total_below_the_invoices_amount() {
	network!(nodes, chanmon_cfgs);
	let (_, payment_hash, payment_secret) =
		get_payment_preimage_hash(&nodes[WALLET], Some(AMOUNT_MSAT + 1), None);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	send(&nodes, &route, payment_hash, secret_only(payment_secret), None);
	let offer = forward(&nodes);
	assert_refused_as_the_htlc(&nodes, &offer, LocalHTLCFailureReason::IncorrectPaymentDetails);
}

#[test]
fn offered_htlc_refused_for_an_expired_invoice() {
	network!(nodes, chanmon_cfgs);
	let wallet = &nodes[WALLET];
	// The wallet's clock is the latest time of the blocks it has seen. An invoice is good for
	// its own time and two hours more.
	let now = 1_900_000_000;
	connect_block(wallet, &create_dummy_block(wallet.best_block_hash(), now, Vec::new()));
	let (payment_hash, payment_secret, _) =
		wallet.node.create_inbound_payment(Some(AMOUNT_MSAT), 3600, None, None).unwrap();
	let expiry = now + 3600 + 7200;
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	send(&nodes, &route, payment_hash, secret_only(payment_secret), None);
	let offer = forward(&nodes);
	assert!(check_offer(&nodes, &offer.add).is_ok());

	// A block at the invoice's last second leaves it payable; one a second later does not.
	connect_block(wallet, &create_dummy_block(wallet.best_block_hash(), expiry, Vec::new()));
	assert!(check_offer(&nodes, &offer.add).is_ok());
	connect_block(wallet, &create_dummy_block(wallet.best_block_hash(), expiry + 1, Vec::new()));
	assert_refused_as_the_htlc(&nodes, &offer, LocalHTLCFailureReason::IncorrectPaymentDetails);
}

#[test]
fn offered_htlc_refused_for_an_expiry_below_the_invoices_final_delta() {
	network!(nodes, chanmon_cfgs);
	// The invoice asks for more blocks than the payer's route leaves.
	let (_, payment_hash, payment_secret) = get_payment_preimage_hash(
		&nodes[WALLET],
		Some(AMOUNT_MSAT),
		Some(TEST_FINAL_CLTV as u16 + 10),
	);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	send(&nodes, &route, payment_hash, secret_only(payment_secret), None);
	let offer = forward(&nodes);
	assert_refused_as_the_htlc(&nodes, &offer, LocalHTLCFailureReason::IncorrectPaymentDetails);
}

/// The wallet receives a first HTLC from the provider and holds it.
fn receive_first(
	nodes: &[Node<'_, '_, '_>], route: &Route, payment_hash: PaymentHash,
	fields: RecipientOnionFields, keysend_preimage: Option<PaymentPreimage>,
) {
	send(nodes, route, payment_hash, fields, keysend_preimage);
	let first = forward(nodes);
	assert!(check_offer(nodes, &first.add).is_ok());
	add(nodes, &first);
}

#[test]
fn offered_htlc_refused_for_a_payment_already_claimable() {
	network!(nodes, chanmon_cfgs);
	let (preimage, payment_hash, payment_secret) = invoice(&nodes);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	receive_first(&nodes, &route, payment_hash, secret_only(payment_secret), None);
	expect_payment_claimable!(nodes[WALLET], payment_hash, payment_secret, AMOUNT_MSAT);

	// The same payment again, while the first is held.
	send(&nodes, &route, payment_hash, secret_only(payment_secret), None);
	let offer = forward(&nodes);
	assert_refused_as_the_htlc(&nodes, &offer, LocalHTLCFailureReason::IncorrectPaymentDetails);

	// The first is untouched.
	let held = Some((AMOUNT_MSAT, AMOUNT_MSAT, payment_secret));
	assert_eq!(nodes[WALLET].node.received_amount_msat(payment_hash), held);
	claim_payment(&nodes[PAYER], &[&nodes[PROVIDER], &nodes[WALLET]], preimage);
}

#[test]
fn offered_htlc_refused_for_a_payment_of_another_kind() {
	network!(nodes, chanmon_cfgs);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	// A spontaneous payment is held.
	let preimage = PaymentPreimage([42; 32]);
	let payment_hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
	let fields = RecipientOnionFields::spontaneous_empty(AMOUNT_MSAT);
	receive_first(&nodes, &route, payment_hash, fields, Some(preimage));
	let events = nodes[WALLET].node.get_and_clear_pending_events();
	assert!(matches!(events[..], [Event::PaymentClaimable { .. }]), "{:?}", events);

	// An HTLC with the same hash pays an invoice.
	let (payment_secret, _) = nodes[WALLET]
		.node
		.create_inbound_payment_for_hash(payment_hash, Some(AMOUNT_MSAT), 7200, None, None)
		.unwrap();
	send(&nodes, &route, payment_hash, secret_only(payment_secret), None);
	let offer = forward(&nodes);
	assert_refused_as_the_htlc(&nodes, &offer, LocalHTLCFailureReason::IncorrectPaymentDetails);

	claim_payment(&nodes[PAYER], &[&nodes[PROVIDER], &nodes[WALLET]], preimage);
}

#[test]
fn offered_htlc_refused_for_a_total_that_differs_from_the_parts_held() {
	network!(nodes, chanmon_cfgs);
	let (_, payment_hash, payment_secret) =
		get_payment_preimage_hash(&nodes[WALLET], Some(3 * AMOUNT_MSAT), None);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	// One part of three is held.
	let fields = RecipientOnionFields::secret_only(payment_secret, 3 * AMOUNT_MSAT);
	receive_first(&nodes, &route, payment_hash, fields, None);
	let held = Some((AMOUNT_MSAT, 3 * AMOUNT_MSAT, payment_secret));
	assert_eq!(nodes[WALLET].node.received_amount_msat(payment_hash), held);

	// A part that gives another total.
	let fields = RecipientOnionFields::secret_only(payment_secret, 4 * AMOUNT_MSAT);
	send(&nodes, &route, payment_hash, fields, None);
	let offer = forward(&nodes);
	assert_refused_as_the_htlc(&nodes, &offer, LocalHTLCFailureReason::IncorrectPaymentDetails);
	assert_eq!(nodes[WALLET].node.received_amount_msat(payment_hash), held);
}

#[test]
fn offered_htlc_refused_for_a_payment_being_claimed() {
	network!(nodes, chanmon_cfgs);
	let direct_channel = create_announced_chan_between_nodes(&nodes, PAYER, WALLET);
	let (payer, wallet) = (&nodes[PAYER], &nodes[WALLET]);
	let (preimage, payment_hash, payment_secret) = invoice(&nodes);

	// A payment comes over the channel the payer has with the wallet.
	let payment_params = PaymentParameters::from_node_id(id(&nodes, WALLET), TEST_FINAL_CLTV)
		.with_bolt11_features(wallet.node.bolt11_invoice_features())
		.unwrap();
	let route_params = RouteParameters::from_payment_params_and_value(payment_params, AMOUNT_MSAT);
	let direct_route = get_route(payer, &route_params).unwrap();
	assert_eq!(direct_route.paths[0].hops.len(), 1);
	send(&nodes, &direct_route, payment_hash, secret_only(payment_secret), None);
	let direct = SendEvent::from_node(payer);
	wallet.node.handle_update_add_htlc(id(&nodes, PAYER), &direct.msgs[0]);
	do_commitment_signed_dance(wallet, payer, &direct.commitment_msg, false, false);
	expect_and_process_pending_htlcs(wallet, false);
	expect_payment_claimable!(wallet, payment_hash, payment_secret, AMOUNT_MSAT);

	// An HTLC with the same hash and secret is offered by the provider.
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	send(&nodes, &route, payment_hash, secret_only(payment_secret), None);
	let offer = forward(&nodes);

	// The wallet starts to claim the payment, and the claim is not persisted yet.
	chanmon_cfgs[WALLET].persister.set_update_ret(ChannelMonitorUpdateStatus::InProgress);
	wallet.node.claim_funds(preimage);
	check_added_monitors(wallet, 1);
	assert!(wallet.node.get_and_clear_pending_events().is_empty());
	assert!(wallet.node.get_and_clear_pending_msg_events().is_empty());
	assert_eq!(wallet.node.received_amount_msat(payment_hash), None);

	assert_refused_as_the_htlc(&nodes, &offer, LocalHTLCFailureReason::IncorrectPaymentDetails);

	// The claim completes.
	let channel_id = direct_channel.2;
	let (update_id, _) = wallet.chain_monitor.get_latest_mon_update_id(channel_id);
	wallet.chain_monitor.chain_monitor.force_channel_monitor_updated(channel_id, update_id);
	expect_payment_claimed!(wallet, payment_hash, AMOUNT_MSAT);
	let mut updates = get_htlc_update_msgs(wallet, &id(&nodes, PAYER));
	payer
		.node
		.handle_update_fulfill_htlc(id(&nodes, WALLET), updates.update_fulfill_htlcs.remove(0));
	do_commitment_signed_dance(payer, wallet, &updates.commitment_signed, false, false);
	expect_payment_sent(payer, preimage, None, true, true);
}

#[test]
fn offered_htlc_to_forward_refused() {
	// An offer is for a payment to the node it is made to. The payer's HTLC, which the
	// provider would forward, is not one the provider accepts as offered: this is the one
	// answer that is not the HTLC's own.
	network!(nodes, chanmon_cfgs);
	let (_, payment_hash, payment_secret) = invoice(&nodes);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	let session_priv = send(&nodes, &route, payment_hash, secret_only(payment_secret), None);
	let payer_event = SendEvent::from_node(&nodes[PAYER]);
	let add = &payer_event.msgs[0];

	let provider = &nodes[PROVIDER];
	let state = provider.node.encode();
	let refusal = provider
		.node
		.check_offered_htlc(
			&id(&nodes, PAYER),
			add.amount_msat,
			add.payment_hash,
			add.cltv_expiry,
			add.onion_routing_packet.clone(),
			add.blinding_point,
			&[],
		)
		.unwrap_err();
	assert!(provider.node.encode() == state);
	assert!(provider.node.get_and_clear_pending_events().is_empty());

	// The payer reads `unknown_next_peer` from the provider.
	let (reason, attribution_data) = match refusal {
		OfferedHtlcFailure::Fail { reason, attribution_data } => (reason, attribution_data),
		OfferedHtlcFailure::Malformed { .. } => panic!("the onion can be read"),
	};
	let source = HTLCSource::OutboundRoute {
		path: route.paths[0].clone(),
		session_priv,
		first_hop_htlc_msat: add.amount_msat,
		payment_id: PaymentId([0; 32]),
		bolt12_invoice: None,
	};
	let decoded = onion_utils::process_onion_failure(
		&Secp256k1::new(),
		&nodes[PAYER].logger,
		&source,
		msgs::OnionErrorPacket { data: reason, attribution_data },
	);
	assert_eq!(decoded.onion_error_code, Some(LocalHTLCFailureReason::UnknownNextPeer));

	// The HTLC itself is forwarded, and the wallet accepts it.
	let offer = Offer { add: add.clone(), commitment_signed: payer_event.commitment_msg };
	provider.node.handle_update_add_htlc(id(&nodes, PAYER), &offer.add);
	do_commitment_signed_dance(provider, &nodes[PAYER], &offer.commitment_signed, false, false);
	expect_and_process_pending_htlcs(provider, false);
	check_added_monitors(provider, 1);
	let mut provider_event = SendEvent::from_node(provider);
	let offer = Offer {
		add: provider_event.msgs.remove(0),
		commitment_signed: provider_event.commitment_msg,
	};
	assert!(check_offer(&nodes, &offer.add).is_ok());
	add_and_expect_claimable(&nodes, &offer, payment_hash, payment_secret);
}

fn add_and_expect_claimable(
	nodes: &[Node<'_, '_, '_>], offer: &Offer, payment_hash: PaymentHash,
	payment_secret: PaymentSecret,
) {
	add(nodes, offer);
	expect_payment_claimable!(nodes[WALLET], payment_hash, payment_secret, AMOUNT_MSAT);
}

/// A failure made from an accepted offer, for a reason found later, is the failure the wallet
/// gives the HTLC itself for that reason. The provider passes on 1 msat more than the onion
/// asks for, so the amount in `incorrect_or_unknown_payment_details` is seen to be the
/// HTLC's, not the onion's.
fn do_failure_of_an_accepted_offer(mpp_timeout: bool) {
	network!(nodes, chanmon_cfgs);
	let wallet = &nodes[WALLET];
	let total_msat = if mpp_timeout { 2 * AMOUNT_MSAT } else { AMOUNT_MSAT };
	let (_, payment_hash, payment_secret) =
		get_payment_preimage_hash(wallet, Some(total_msat), None);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	let fields = RecipientOnionFields::secret_only(payment_secret, total_msat);
	send(&nodes, &route, payment_hash, fields, None);
	let offer = forward_with(&nodes, |_| {}, |forward| forward.outgoing_amt_msat += 1);
	assert_eq!(offer.add.amount_msat, AMOUNT_MSAT + 1);
	let offered = check_offer(&nodes, &offer.add).unwrap();
	assert_eq!(offered.total_msat, total_msat);
	assert_eq!(offered.onion_amount_msat, AMOUNT_MSAT);
	assert_eq!(offered.payment_hash(), payment_hash);

	let (made, reason, data) = if mpp_timeout {
		let reason = LocalHTLCFailureReason::MPPTimeout;
		assert_eq!(offered.failure(reason), Ok(offered.mpp_timeout_failure()));
		(offered.mpp_timeout_failure(), reason, Vec::new())
	} else {
		(
			wallet.node.offered_htlc_payment_details_failure(&offered),
			LocalHTLCFailureReason::IncorrectPaymentDetails,
			payment_details_data(AMOUNT_MSAT + 1, wallet_height(&nodes)),
		)
	};
	// The general failure takes no reason whose message carries data.
	for with_data in [
		LocalHTLCFailureReason::IncorrectPaymentDetails,
		LocalHTLCFailureReason::PaymentClaimBuffer,
		LocalHTLCFailureReason::FinalIncorrectCLTVExpiry,
		LocalHTLCFailureReason::FinalIncorrectHTLCAmount,
		LocalHTLCFailureReason::FeeInsufficient,
		LocalHTLCFailureReason::TemporaryChannelFailure,
		LocalHTLCFailureReason::InvalidOnionBlinding,
		LocalHTLCFailureReason::InvalidOnionPayload,
	] {
		assert_eq!(offered.failure(with_data), Err(()));
	}

	add(&nodes, &offer);
	if mpp_timeout {
		// The other part never comes.
		assert!(wallet.node.get_and_clear_pending_events().is_empty());
		for _ in 0..MPP_TIMEOUT_TICKS {
			wallet.node.timer_tick_occurred();
		}
	} else {
		let events = wallet.node.get_and_clear_pending_events();
		assert!(matches!(events[..], [Event::PaymentClaimable { .. }]), "{:?}", events);
		wallet.node.fail_htlc_backwards_with_reason(
			&payment_hash,
			FailureCode::IncorrectOrUnknownPaymentDetails,
		);
	}
	let (failure, code, read_data) = take_failure(&nodes);
	assert_eq!(made, failure);
	assert_eq!(code, reason.failure_code());
	assert_eq!(read_data, data);
}

#[test]
fn offered_htlc_failure_for_parts_that_never_came() {
	do_failure_of_an_accepted_offer(true);
}

#[test]
fn offered_htlc_failure_for_payment_details() {
	do_failure_of_an_accepted_offer(false);
}

#[test]
fn offered_htlc_counted_with_the_part_received() {
	network!(nodes, chanmon_cfgs);
	let wallet = &nodes[WALLET];
	let total_msat = 2 * AMOUNT_MSAT;
	let (_, payment_hash, payment_secret) =
		get_payment_preimage_hash(wallet, Some(total_msat), None);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	let fields = RecipientOnionFields::secret_only(payment_secret, total_msat);
	assert_eq!(wallet.node.received_amount_msat(payment_hash), None);

	// One part is received.
	receive_first(&nodes, &route, payment_hash, fields.clone(), None);
	assert!(wallet.node.get_and_clear_pending_events().is_empty());
	let held = Some((AMOUNT_MSAT, total_msat, payment_secret));
	assert_eq!(wallet.node.received_amount_msat(payment_hash), held);

	// The other is offered: with it the payment is complete, and the wallet still holds one
	// part only.
	send(&nodes, &route, payment_hash, fields, None);
	let offer = forward(&nodes);
	let offered = check_offer(&nodes, &offer.add).unwrap();
	assert_eq!(offered.payment_secret, Some(payment_secret));
	assert_eq!(offered.total_msat, total_msat);
	assert_eq!(AMOUNT_MSAT + offered.onion_amount_msat, total_msat);
	assert_eq!(wallet.node.received_amount_msat(payment_hash), held);

	// Added, it completes the payment.
	add(&nodes, &offer);
	expect_payment_claimable!(wallet, payment_hash, payment_secret, total_msat);
	let held = Some((total_msat, total_msat, payment_secret));
	assert_eq!(wallet.node.received_amount_msat(payment_hash), held);
}

/// A payment to a blinded path that the provider introduces (the provider's `update_add_htlc`
/// carries the blinding point) or that the wallet introduces itself (the onion carries it),
/// there with a dummy hop for the wallet to peel before the last one or without.
fn do_blinded(wallet_introduces: bool, dummy_hop: bool, refused: bool) {
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &[None, None, None]);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);
	create_announced_chan_between_nodes(&nodes, PAYER, PROVIDER);
	let channel_update = create_announced_chan_between_nodes(&nodes, PROVIDER, WALLET).0.contents;
	let wallet_keys = &chanmon_cfgs[WALLET].keys_manager;

	let (_, payment_hash, payment_secret) = invoice(&nodes);
	let path = if wallet_introduces {
		let payee_tlvs = ReceiveTlvs {
			payment_secret,
			payment_constraints: PaymentConstraints {
				max_cltv_expiry: u32::MAX,
				htlc_minimum_msat: channel_update.htlc_minimum_msat,
			},
			payment_context: PaymentContext::Bolt12Refund(Bolt12RefundContext {
				payment_metadata: None,
			}),
		};
		let dummy_hops = if dummy_hop { vec![DummyTlvs::default()] } else { Vec::new() };
		BlindedPaymentPath::new_with_dummy_hops(
			&[],
			id(&nodes, WALLET),
			&dummy_hops,
			wallet_keys.get_receive_auth_key(),
			payee_tlvs,
			u64::MAX,
			TEST_FINAL_CLTV as u16,
			wallet_keys,
			&Secp256k1::new(),
		)
		.unwrap()
	} else {
		blinded_payment_path(
			payment_secret,
			1,
			1_0000_0000,
			vec![id(&nodes, PROVIDER), id(&nodes, WALLET)],
			&[&channel_update],
			wallet_keys,
		)
	};
	let route_params = RouteParameters::from_payment_params_and_value(
		PaymentParameters::blinded(vec![path]),
		AMOUNT_MSAT,
	);
	let route = get_route(&nodes[PAYER], &route_params).unwrap();
	send(&nodes, &route, payment_hash, RecipientOnionFields::spontaneous_empty(AMOUNT_MSAT), None);
	let offer = forward_with(
		&nodes,
		|_| {},
		|forward| {
			if refused {
				forward.outgoing_amt_msat -= 1
			}
		},
	);
	assert_eq!(offer.add.blinding_point.is_some(), !wallet_introduces);

	// A hop that got its blinding point from the hop before it fails with one answer whatever
	// the reason: that the blinding was wrong. So does the wallet after it peeled a dummy hop
	// of its own. The introduction node of a path that it also ends, with no hop before the
	// last, gets the blinding point from the onion and fails as an unblinded hop does.
	let unblinded = wallet_introduces && !dummy_hop;
	let blinded_failure = OfferedHtlcFailure::Malformed {
		sha256_of_onion: [0; 32],
		failure_code: LocalHTLCFailureReason::InvalidOnionBlinding.failure_code(),
	};
	let read = |reason: LocalHTLCFailureReason| {
		if unblinded {
			reason
		} else {
			LocalHTLCFailureReason::InvalidOnionBlinding
		}
	};
	if refused {
		let reason = read(LocalHTLCFailureReason::FinalIncorrectHTLCAmount);
		let (refusal, _) = assert_refused_as_the_htlc(&nodes, &offer, reason);
		if unblinded {
			assert!(matches!(refusal, OfferedHtlcFailure::Fail { .. }));
		} else {
			assert_eq!(refusal, blinded_failure);
		}
		return;
	}

	let offered = check_offer(&nodes, &offer.add).unwrap();
	assert_eq!(offered.onion_amount_msat, AMOUNT_MSAT);
	assert_eq!(offered.total_msat, AMOUNT_MSAT);
	assert_eq!(offered.payment_secret, Some(payment_secret));

	// A failure for a reason found later is the one the HTLC itself gets.
	let made = offered.failure(LocalHTLCFailureReason::TemporaryNodeFailure).unwrap();
	add(&nodes, &offer);
	let events = nodes[WALLET].node.get_and_clear_pending_events();
	assert!(matches!(events[..], [Event::PaymentClaimable { .. }]), "{:?}", events);
	nodes[WALLET]
		.node
		.fail_htlc_backwards_with_reason(&payment_hash, FailureCode::TemporaryNodeFailure);
	let (failure, code, _) = take_failure(&nodes);
	assert_eq!(made, failure);
	assert_eq!(code, read(LocalHTLCFailureReason::TemporaryNodeFailure).failure_code());
	if unblinded {
		assert!(matches!(made, OfferedHtlcFailure::Fail { .. }));
	} else {
		assert_eq!(made, blinded_failure);
	}
}

#[test]
fn offered_htlc_accepted_in_a_blinded_path() {
	do_blinded(false, false, false);
}

#[test]
fn offered_htlc_refused_in_a_blinded_path() {
	do_blinded(false, false, true);
}

#[test]
fn offered_htlc_accepted_in_a_blinded_path_the_wallet_introduces() {
	do_blinded(true, false, false);
}

#[test]
fn offered_htlc_refused_in_a_blinded_path_the_wallet_introduces() {
	do_blinded(true, false, true);
}

#[test]
fn offered_htlc_accepted_in_a_blinded_path_with_a_dummy_hop() {
	do_blinded(true, true, false);
}

#[test]
fn offered_htlc_refused_in_a_blinded_path_with_a_dummy_hop() {
	do_blinded(true, true, true);
}

// Offers of one payment checked against each other. The first part comes through the
// provider, the second straight from the payer on a channel the two have, so that both can be
// offered before either is added.

/// The payer sends one HTLC straight to the wallet. Not delivered: what the payer would offer.
fn send_direct(
	nodes: &[Node<'_, '_, '_>], payment_hash: PaymentHash, onion: RecipientOnionFields,
	keysend_preimage: Option<PaymentPreimage>,
) -> Offer {
	let payment_params = PaymentParameters::from_node_id(id(nodes, WALLET), TEST_FINAL_CLTV)
		.with_bolt11_features(nodes[WALLET].node.bolt11_invoice_features())
		.unwrap();
	let route_params = RouteParameters::from_payment_params_and_value(payment_params, AMOUNT_MSAT);
	let route = get_route(&nodes[PAYER], &route_params).unwrap();
	assert_eq!(route.paths.len(), 1);
	assert_eq!(route.paths[0].hops.len(), 1);
	send(nodes, &route, payment_hash, onion, keysend_preimage);
	let mut payer_event = SendEvent::from_node(&nodes[PAYER]);
	assert_eq!(payer_event.node_id, id(nodes, WALLET));
	assert_eq!(payer_event.msgs.len(), 1);
	Offer { add: payer_event.msgs.remove(0), commitment_signed: payer_event.commitment_msg }
}

/// The payer adds the HTLC it offered to its channel with the wallet, and the wallet handles
/// it.
fn add_direct(nodes: &[Node<'_, '_, '_>], offer: &Offer) {
	let wallet = &nodes[WALLET];
	wallet.node.handle_update_add_htlc(id(nodes, PAYER), &offer.add);
	do_commitment_signed_dance(wallet, &nodes[PAYER], &offer.commitment_signed, false, false);
	while wallet.node.needs_pending_htlc_processing() {
		wallet.node.process_pending_htlc_forwards();
	}
}

/// The failure the wallet has for the HTLC the payer added straight to it, with the code and
/// data the payer reads.
fn take_failure_direct(nodes: &[Node<'_, '_, '_>]) -> (OfferedHtlcFailure, u16, Vec<u8>) {
	let (payer, wallet) = (&nodes[PAYER], &nodes[WALLET]);
	while wallet.node.needs_pending_htlc_processing() {
		wallet.node.process_pending_htlc_forwards();
	}
	let events = wallet.node.get_and_clear_pending_events();
	assert_eq!(events.len(), 1, "{:?}", events);
	assert!(matches!(events[0], Event::HTLCHandlingFailed { .. }), "{:?}", events);
	check_added_monitors(wallet, 1);
	let updates = get_htlc_update_msgs(wallet, &id(nodes, PAYER));
	assert_eq!(updates.update_fail_htlcs.len(), 1);
	let fail = &updates.update_fail_htlcs[0];
	payer.node.handle_update_fail_htlc(id(nodes, WALLET), fail);
	let failure = OfferedHtlcFailure::Fail {
		reason: fail.reason.clone(),
		attribution_data: fail.attribution_data.clone(),
	};
	do_commitment_signed_dance(payer, wallet, &updates.commitment_signed, false, false);
	let mut read = None;
	for event in payer.node.get_and_clear_pending_events() {
		if let Event::PaymentPathFailed { error_code, error_data, .. } = event {
			assert!(read.is_none());
			read = Some((error_code.unwrap(), error_data.unwrap_or_default()));
		}
	}
	let (code, data) = read.expect("the payer reads the failure");
	(failure, code, data)
}

/// One HTLC of a payment hash as the payer sends it.
struct Part {
	fields: RecipientOnionFields,
	keysend_preimage: Option<PaymentPreimage>,
}

/// What two offers of one payment hash come to.
#[derive(PartialEq)]
enum TwoOffers {
	/// The two are parts of one payment, which they complete.
	Complete,
	/// The second cannot be a part of the first's payment, which is not complete.
	SecondRefused,
	/// The first is a whole payment, and the second comes after it.
	SecondRefusedAfterTheTotal,
}

/// Two HTLCs of one payment hash are offered, the first through the provider and the second
/// straight from the payer, and neither is added. Each is accepted when checked alone. With
/// the first passed as accepted, the second gets what the wallet answers to the second HTLC
/// when both are added in that order, byte for byte; and the first, checked with the second
/// passed as accepted, gets the same verdict.
fn do_two_offers(
	parts: impl FnOnce(&[Node<'_, '_, '_>]) -> (PaymentHash, Part, Part), expected: TwoOffers,
) {
	network!(nodes, chanmon_cfgs);
	create_announced_chan_between_nodes(&nodes, PAYER, WALLET);
	let wallet = &nodes[WALLET];
	let (payment_hash, first, second) = parts(&nodes);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	send(&nodes, &route, payment_hash, first.fields, first.keysend_preimage);
	let first_offer = forward(&nodes);
	let second_offer = send_direct(&nodes, payment_hash, second.fields, second.keysend_preimage);

	let first_alone = check_offer_from(&nodes, PROVIDER, &first_offer.add, &[]).unwrap();
	let second_alone = check_offer_from(&nodes, PAYER, &second_offer.add, &[]).unwrap();
	assert_eq!(first_alone.payment_hash(), second_alone.payment_hash());
	let second_checked = check_offer_from(&nodes, PAYER, &second_offer.add, &[&first_alone]);
	let first_checked = check_offer_from(&nodes, PROVIDER, &first_offer.add, &[&second_alone]);
	assert_eq!(first_checked.is_ok(), second_checked.is_ok());

	add(&nodes, &first_offer);
	if expected == TwoOffers::SecondRefusedAfterTheTotal {
		let events = wallet.node.get_and_clear_pending_events();
		assert!(matches!(events[..], [Event::PaymentClaimable { .. }]), "{:?}", events);
	} else {
		assert!(wallet.node.get_and_clear_pending_events().is_empty());
	}
	add_direct(&nodes, &second_offer);
	if expected == TwoOffers::Complete {
		assert_eq!(second_checked, Ok(second_alone));
		let events = wallet.node.get_and_clear_pending_events();
		assert!(matches!(events[..], [Event::PaymentClaimable { .. }]), "{:?}", events);
	} else {
		let (failure, code, data) = take_failure_direct(&nodes);
		assert_eq!(second_checked, Err(failure));
		assert_eq!(code, LocalHTLCFailureReason::IncorrectPaymentDetails.failure_code());
		assert_eq!(data, payment_details_data(AMOUNT_MSAT, wallet_height(&nodes)));
	}
}

/// A payment hash the wallet knows the preimage of, with a payment secret for an invoice of
/// `AMOUNT_MSAT` for it.
fn invoice_for_a_known_preimage(
	nodes: &[Node<'_, '_, '_>],
) -> (PaymentPreimage, PaymentHash, PaymentSecret) {
	let preimage = PaymentPreimage([42; 32]);
	let payment_hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
	let (payment_secret, _) = nodes[WALLET]
		.node
		.create_inbound_payment_for_hash(payment_hash, Some(AMOUNT_MSAT), 7200, None, None)
		.unwrap();
	(preimage, payment_hash, payment_secret)
}

fn part(payment_secret: PaymentSecret, total_msat: u64) -> Part {
	Part {
		fields: RecipientOnionFields::secret_only(payment_secret, total_msat),
		keysend_preimage: None,
	}
}

#[test]
fn offered_htlcs_of_one_payment_complete_it() {
	// Two halves: held to the total together, the second is the last part, and is accepted.
	do_two_offers(
		|nodes| {
			let (_, payment_hash, secret) = invoice(nodes);
			(payment_hash, part(secret, 2 * AMOUNT_MSAT), part(secret, 2 * AMOUNT_MSAT))
		},
		TwoOffers::Complete,
	);
}

#[test]
fn offered_htlc_refused_after_offers_that_reach_the_total() {
	// The first is the whole payment. One more part is refused, as a part that comes after
	// the total was reached is.
	do_two_offers(
		|nodes| {
			let (_, payment_hash, secret) = invoice(nodes);
			(payment_hash, part(secret, AMOUNT_MSAT), part(secret, AMOUNT_MSAT))
		},
		TwoOffers::SecondRefusedAfterTheTotal,
	);
}

#[test]
fn offered_htlc_refused_for_a_total_that_differs_from_an_offers() {
	do_two_offers(
		|nodes| {
			let (_, payment_hash, secret) = invoice(nodes);
			(payment_hash, part(secret, 3 * AMOUNT_MSAT), part(secret, 4 * AMOUNT_MSAT))
		},
		TwoOffers::SecondRefused,
	);
}

#[test]
fn offered_htlc_refused_for_a_payment_secret_that_differs_from_an_offers() {
	// Two secrets of ours for one payment hash: each part verifies, and they are not parts
	// of one payment.
	do_two_offers(
		|nodes| {
			let (_, payment_hash, first_secret) = invoice_for_a_known_preimage(nodes);
			// A secret is made from what it binds: another expiry gives another secret.
			let (second_secret, _) = nodes[WALLET]
				.node
				.create_inbound_payment_for_hash(payment_hash, Some(AMOUNT_MSAT), 3600, None, None)
				.unwrap();
			assert_ne!(first_secret, second_secret);
			let total_msat = 2 * AMOUNT_MSAT;
			(payment_hash, part(first_secret, total_msat), part(second_secret, total_msat))
		},
		TwoOffers::SecondRefused,
	);
}

#[test]
fn offered_htlc_refused_for_an_even_custom_tlv_an_offer_lacks() {
	// The case of the review: free for anyone with an invoice, were the two checked alone.
	do_two_offers(
		|nodes| {
			use crate::ln::outbound_payment::RecipientCustomTlvs;
			let (_, payment_hash, secret) = invoice(nodes);
			let mut second = part(secret, 2 * AMOUNT_MSAT);
			let custom_tlvs = RecipientCustomTlvs::new(vec![(65536, vec![1])]).unwrap();
			second.fields = second.fields.with_custom_tlvs(custom_tlvs);
			(payment_hash, part(secret, 2 * AMOUNT_MSAT), second)
		},
		TwoOffers::SecondRefused,
	);
}

#[test]
fn offered_htlc_refused_for_a_payment_of_another_kind_than_an_offers() {
	// The first pays an invoice, the second is a spontaneous payment of the same hash.
	do_two_offers(
		|nodes| {
			let (preimage, payment_hash, secret) = invoice_for_a_known_preimage(nodes);
			let second = Part {
				fields: RecipientOnionFields::spontaneous_empty(AMOUNT_MSAT),
				keysend_preimage: Some(preimage),
			};
			(payment_hash, part(secret, 2 * AMOUNT_MSAT), second)
		},
		TwoOffers::SecondRefused,
	);
}

#[test]
fn offered_htlc_accepted_before_is_counted_once() {
	// What the caller may leave in the offers it passes. An offer whose HTLC has arrived
	// since, an offer given twice, and the offer being checked itself are each counted once:
	// counted twice, the two halves here would be past the total and the offer refused.
	network!(nodes, chanmon_cfgs);
	create_announced_chan_between_nodes(&nodes, PAYER, WALLET);
	let wallet = &nodes[WALLET];
	let total_msat = 2 * AMOUNT_MSAT;
	let (_, payment_hash, payment_secret) = invoice(&nodes);
	let fields = RecipientOnionFields::secret_only(payment_secret, total_msat);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	send(&nodes, &route, payment_hash, fields.clone(), None);
	let first_offer = forward(&nodes);
	let second_offer = send_direct(&nodes, payment_hash, fields, None);
	let first = check_offer_from(&nodes, PROVIDER, &first_offer.add, &[]).unwrap();
	let second = check_offer_from(&nodes, PAYER, &second_offer.add, &[&first]).unwrap();

	// Given twice, and with the offer being checked among them.
	let again = check_offer_from(&nodes, PAYER, &second_offer.add, &[&first, &first, &second]);
	assert_eq!(again.as_ref(), Ok(&second));
	// In any order.
	let again = check_offer_from(&nodes, PAYER, &second_offer.add, &[&second, &first]);
	assert_eq!(again.as_ref(), Ok(&second));
	assert!(check_offer_from(&nodes, PROVIDER, &first_offer.add, &[&second, &first]).is_ok());

	// The first HTLC arrives. Its offer, still passed, is the part that is held.
	add(&nodes, &first_offer);
	assert!(wallet.node.get_and_clear_pending_events().is_empty());
	let held = Some((AMOUNT_MSAT, total_msat, payment_secret));
	assert_eq!(wallet.node.received_amount_msat(payment_hash), held);
	let again = check_offer_from(&nodes, PAYER, &second_offer.add, &[&first]);
	assert_eq!(again.as_ref(), Ok(&second));
	assert_eq!(check_offer_from(&nodes, PAYER, &second_offer.add, &[]).as_ref(), Ok(&second));

	add_direct(&nodes, &second_offer);
	expect_payment_claimable!(wallet, payment_hash, payment_secret, total_msat);
}

#[test]
fn offered_htlc_accepted_before_and_no_longer_acceptable_is_left_out() {
	// An offer that was accepted and has come too close to its expiry since would be failed
	// if it were added, and does not count: an offer of the whole payment made after it is
	// accepted, where it would be refused as coming after the total.
	network!(nodes, chanmon_cfgs);
	create_announced_chan_between_nodes(&nodes, PAYER, WALLET);
	let (_, payment_hash, payment_secret) = invoice(&nodes);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	send(&nodes, &route, payment_hash, secret_only(payment_secret), None);
	let first_offer = forward(&nodes);
	let first = check_offer_from(&nodes, PROVIDER, &first_offer.add, &[]).unwrap();

	let blocks = first.last_height() + 1 - wallet_height(&nodes);
	connect_blocks(&nodes[PAYER], blocks);
	connect_blocks(&nodes[WALLET], blocks);
	assert!(check_offer_from(&nodes, PROVIDER, &first_offer.add, &[]).is_err());

	let second_offer = send_direct(&nodes, payment_hash, secret_only(payment_secret), None);
	assert!(second_offer.add.cltv_expiry > first_offer.add.cltv_expiry);
	assert!(check_offer_from(&nodes, PAYER, &second_offer.add, &[&first]).is_ok());
	add_direct(&nodes, &second_offer);
	expect_payment_claimable!(nodes[WALLET], payment_hash, payment_secret, AMOUNT_MSAT);
}

#[test]
fn received_amount_is_what_the_senders_onions_give() {
	// A part that came in short of its onion's amount by a fee the provider skimmed, on a
	// channel where the wallet accepts that: it counts for what its onion says, as it does
	// when the wallet decides whether the payment is complete.
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let mut wallet_config = test_default_channel_config();
	wallet_config.channel_config.accept_underpaying_htlcs = true;
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &[None, None, Some(wallet_config)]);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);
	create_announced_chan_between_nodes(&nodes, PAYER, PROVIDER);
	create_announced_chan_between_nodes(&nodes, PROVIDER, WALLET);
	let wallet = &nodes[WALLET];
	let total_msat = 2 * AMOUNT_MSAT;
	let skimmed_msat = 1_000;
	let (_, payment_hash, payment_secret) = invoice(&nodes);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	let fields = RecipientOnionFields::secret_only(payment_secret, total_msat);
	send(&nodes, &route, payment_hash, fields, None);
	let offer = forward_with(
		&nodes,
		|_| {},
		|forward| {
			forward.outgoing_amt_msat -= skimmed_msat;
			forward.skimmed_fee_msat = Some(skimmed_msat);
		},
	);
	assert_eq!(offer.add.amount_msat, AMOUNT_MSAT - skimmed_msat);
	assert_eq!(offer.add.skimmed_fee_msat, Some(skimmed_msat));
	add(&nodes, &offer);
	assert!(wallet.node.get_and_clear_pending_events().is_empty());
	assert_eq!(
		wallet.node.received_amount_msat(payment_hash),
		Some((AMOUNT_MSAT, total_msat, payment_secret))
	);
}

/// An onion that has the wallet forward the HTLC to a channel it does not have. The wallet
/// answers the offer as it answers the HTLC. `short`: the provider passes on 1 msat less than
/// the wallet is to forward. `delta`: the blocks the onion leaves the wallet.
fn do_forward_at_the_wallet(short: bool, delta: u32, reason: LocalHTLCFailureReason) {
	network!(nodes, chanmon_cfgs);
	let (_, payment_hash, payment_secret) = invoice(&nodes);
	let mut route = route_to_wallet(&nodes, AMOUNT_MSAT);
	let mut beyond = route.paths[0].hops[1].clone();
	beyond.pubkey = id(&nodes, PAYER);
	beyond.short_channel_id = 42;
	route.paths[0].hops[1].fee_msat = 0;
	route.paths[0].hops[1].cltv_expiry_delta = delta;
	route.paths[0].hops.push(beyond);
	send(&nodes, &route, payment_hash, secret_only(payment_secret), None);
	let offer = forward_with(
		&nodes,
		|_| {},
		|forward| {
			if short {
				forward.outgoing_amt_msat -= 1
			}
		},
	);
	let refusal = check_offer(&nodes, &offer.add).unwrap_err();
	add(&nodes, &offer);
	let (failure, code, _) = take_failure(&nodes);
	assert_eq!(refusal, failure);
	assert_eq!(code, reason.failure_code());
}

#[test]
fn offered_htlc_to_forward_to_no_channel_refused_as_the_htlc() {
	do_forward_at_the_wallet(false, 72, LocalHTLCFailureReason::UnknownNextPeer);
}

#[test]
fn offered_htlc_to_forward_for_too_small_a_fee_refused_as_the_htlc() {
	do_forward_at_the_wallet(true, 72, LocalHTLCFailureReason::FeeInsufficient);
}

#[test]
fn offered_htlc_to_forward_with_too_few_blocks_refused_as_the_htlc() {
	let delta = crate::ln::channelmanager::MIN_CLTV_EXPIRY_DELTA as u32 - 1;
	do_forward_at_the_wallet(false, delta, LocalHTLCFailureReason::IncorrectCLTVExpiry);
}

/// The last height an accepted offer names: the offer passes there, and one block later the
/// offer and the HTLC itself are refused. `final_delta`: bound into the payment secret.
fn do_last_height(final_delta: Option<u16>, reason: LocalHTLCFailureReason) {
	network!(nodes, chanmon_cfgs);
	let (_, payment_hash, payment_secret) =
		get_payment_preimage_hash(&nodes[WALLET], Some(AMOUNT_MSAT), final_delta);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	send(&nodes, &route, payment_hash, secret_only(payment_secret), None);
	let offer = forward(&nodes);
	let offered = check_offer(&nodes, &offer.add).unwrap();
	let by_buffer = offer.add.cltv_expiry - HTLC_FAIL_BACK_BUFFER - 2;
	let last_height = match final_delta {
		Some(final_delta) => offer.add.cltv_expiry - final_delta as u32,
		None => by_buffer,
	};
	assert!(last_height <= by_buffer);
	assert_eq!(offered.last_height(), last_height);
	// The expiry time is read without the final delta that shares its bytes.
	let expiry_time = offered.payment_expiry_time().unwrap();
	assert!(expiry_time < u32::MAX as u64, "{}", expiry_time);
	assert!(last_height > wallet_height(&nodes));

	connect_blocks(&nodes[WALLET], last_height - wallet_height(&nodes));
	assert_eq!(check_offer(&nodes, &offer.add), Ok(offered));
	connect_blocks(&nodes[WALLET], 1);
	assert_refused_as_the_htlc(&nodes, &offer, reason);
}

#[test]
fn offered_htlc_last_height_by_the_blocks_needed_to_claim() {
	do_last_height(None, LocalHTLCFailureReason::PaymentClaimBuffer);
}

#[test]
fn offered_htlc_last_height_by_the_invoices_final_delta() {
	// A final delta above the blocks needed to claim, and below what the route leaves.
	let final_delta = HTLC_FAIL_BACK_BUFFER as u16 + 20;
	assert!((final_delta as u32) < TEST_FINAL_CLTV);
	do_last_height(Some(final_delta), LocalHTLCFailureReason::IncorrectPaymentDetails);
}

#[test]
fn offered_htlc_names_the_time_its_payment_expires() {
	network!(nodes, chanmon_cfgs);
	let wallet = &nodes[WALLET];
	let now = 1_900_000_000;
	connect_block(wallet, &create_dummy_block(wallet.best_block_hash(), now, Vec::new()));
	let (payment_hash, payment_secret, _) =
		wallet.node.create_inbound_payment(Some(AMOUNT_MSAT), 3600, None, None).unwrap();
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	send(&nodes, &route, payment_hash, secret_only(payment_secret), None);
	let offer = forward(&nodes);
	let offered = check_offer(&nodes, &offer.add).unwrap();
	// The invoice's own time and the two hours more that the wallet gives it.
	let expiry = offered.payment_expiry_time().unwrap();
	assert_eq!(expiry, now as u64 + 3600 + 7200);

	// At that second the offer is accepted; one second later it and the HTLC are refused.
	let expiry = expiry as u32;
	connect_block(wallet, &create_dummy_block(wallet.best_block_hash(), expiry, Vec::new()));
	assert!(check_offer(&nodes, &offer.add).is_ok());
	connect_block(wallet, &create_dummy_block(wallet.best_block_hash(), expiry + 1, Vec::new()));
	assert_refused_as_the_htlc(&nodes, &offer, LocalHTLCFailureReason::IncorrectPaymentDetails);
}

#[test]
fn offered_htlc_names_no_expiry_time_for_a_spontaneous_payment() {
	network!(nodes, chanmon_cfgs);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	let preimage = PaymentPreimage([42; 32]);
	let payment_hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
	let fields = RecipientOnionFields::spontaneous_empty(AMOUNT_MSAT);
	send(&nodes, &route, payment_hash, fields, Some(preimage));
	let offer = forward(&nodes);
	let offered = check_offer(&nodes, &offer.add).unwrap();
	assert_eq!(offered.payment_expiry_time(), None);
	assert_eq!(offered.last_height(), offer.add.cltv_expiry - HTLC_FAIL_BACK_BUFFER - 2);
}

#[test]
fn offered_htlc_debug_shows_no_secret() {
	use crate::sign::Recipient;
	network!(nodes, chanmon_cfgs);
	let (_, payment_hash, payment_secret) = invoice(&nodes);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	send(&nodes, &route, payment_hash, secret_only(payment_secret), None);
	let offer = forward(&nodes);
	let offered = check_offer(&nodes, &offer.add).unwrap();
	let shown = format!("{:?} {:#?}", offered, offered);
	assert!(shown.contains("onion_amount_msat"));

	// The onion's shared secret, the payment secret and the onion itself, as bytes are
	// shown and as hex.
	let onion = &offer.add.onion_routing_packet;
	let shared_secret = nodes[WALLET]
		.keys_manager
		.ecdh(Recipient::Node, onion.public_key.as_ref().unwrap(), None)
		.unwrap()
		.secret_bytes();
	let hex = |bytes: &[u8]| bytes.iter().map(|byte| format!("{:02x}", byte)).collect::<String>();
	let pretty = |bytes: &[u8]| format!("{:#?}", bytes);
	for secret in [&shared_secret[..], &payment_secret.0[..], &onion.hmac[..]] {
		assert!(!shown.contains(&format!("{:?}", secret)));
		assert!(!shown.contains(&pretty(secret)));
		assert!(!shown.contains(&hex(secret)));
		// Nor a part of it.
		assert!(!shown.contains(&hex(&secret[..4])));
		assert!(!shown.contains(&format!("{:?}", &secret[..4]).trim_matches(&['[', ']'][..])));
	}
}

#[test]
fn offered_htlc_to_forward_into_a_blinded_path_the_wallet_introduces_refused_as_the_htlc() {
	// The wallet is the introduction node of a blinded path to a node beyond it, which is
	// offline, so the wallet fails the forward. An introduction node fails with
	// `invalid_onion_blinding` in a failure of the ordinary kind, encrypted for the payer:
	// not as a hop inside the path does, and not with its real reason.
	let chanmon_cfgs = create_chanmon_cfgs(4);
	let node_cfgs = create_node_cfgs(4, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(4, &node_cfgs, &[None, None, None, None]);
	let nodes = create_network(4, &node_cfgs, &node_chanmgrs);
	const BEYOND: usize = 3;
	create_announced_chan_between_nodes(&nodes, PAYER, PROVIDER);
	create_announced_chan_between_nodes(&nodes, PROVIDER, WALLET);
	let channel_update = create_announced_chan_between_nodes(&nodes, WALLET, BEYOND).0.contents;

	let (_, payment_hash, payment_secret) =
		get_payment_preimage_hash(&nodes[BEYOND], Some(AMOUNT_MSAT), None);
	let path = blinded_payment_path(
		payment_secret,
		1,
		1_0000_0000,
		vec![id(&nodes, WALLET), id(&nodes, BEYOND)],
		&[&channel_update],
		&chanmon_cfgs[BEYOND].keys_manager,
	);
	let route_params = RouteParameters::from_payment_params_and_value(
		PaymentParameters::blinded(vec![path]),
		AMOUNT_MSAT,
	);
	let route = get_route(&nodes[PAYER], &route_params).unwrap();
	send(&nodes, &route, payment_hash, RecipientOnionFields::spontaneous_empty(AMOUNT_MSAT), None);
	let offer = forward(&nodes);
	// The blinding point is in the onion, for the wallet to start the path with.
	assert!(offer.add.blinding_point.is_none());
	nodes[WALLET].node.peer_disconnected(id(&nodes, BEYOND));
	nodes[BEYOND].node.peer_disconnected(id(&nodes, WALLET));

	let (refusal, _) =
		assert_refused_as_the_htlc(&nodes, &offer, LocalHTLCFailureReason::InvalidOnionBlinding);
	assert!(matches!(refusal, OfferedHtlcFailure::Fail { .. }));
}

#[test]
fn offered_htlc_accepted_as_a_trampoline_payment() {
	// A payment the wallet receives as the last trampoline node, through a blinded path of
	// its own inside the trampoline onion. A failure made from the accepted offer is
	// encrypted with both onions' shared secrets, as the HTLC's own failure is.
	use crate::routing::router::{BlindedTail, Path, RouteHop, TrampolineHop};
	use crate::types::features::{ChannelFeatures, Features, NodeFeatures};
	network!(nodes, chanmon_cfgs);
	let wallet = &nodes[WALLET];
	let scid_to = |from: usize, to: usize| {
		let channels = nodes[from].node.list_channels();
		let channel =
			channels.iter().find(|channel| channel.counterparty.node_id == id(&nodes, to));
		channel.unwrap().short_channel_id.unwrap()
	};
	let (_, payment_hash, payment_secret) = invoice(&nodes);
	let payee_tlvs = ReceiveTlvs {
		payment_secret,
		payment_constraints: PaymentConstraints { max_cltv_expiry: u32::MAX, htlc_minimum_msat: 1 },
		payment_context: PaymentContext::Bolt12Refund(Bolt12RefundContext {
			payment_metadata: None,
		}),
	};
	let blinded_path = BlindedPaymentPath::new(
		&[],
		id(&nodes, WALLET),
		wallet.keys_manager.get_receive_auth_key(),
		payee_tlvs,
		u64::MAX,
		0,
		wallet.keys_manager,
		&Secp256k1::new(),
	)
	.unwrap();
	let hop = |to: usize, scid: u64, fee_msat: u64, cltv_expiry_delta: u32| RouteHop {
		pubkey: id(&nodes, to),
		node_features: NodeFeatures::empty(),
		short_channel_id: scid,
		channel_features: ChannelFeatures::empty(),
		fee_msat,
		cltv_expiry_delta,
		maybe_announced_channel: false,
	};
	let route = Route {
		paths: vec![Path {
			hops: vec![
				hop(PROVIDER, scid_to(PAYER, PROVIDER), 1000, 48),
				hop(WALLET, scid_to(PROVIDER, WALLET), 0, 104 + 39),
			],
			blinded_tail: Some(BlindedTail {
				trampoline_hops: vec![TrampolineHop {
					pubkey: id(&nodes, WALLET),
					node_features: Features::empty(),
					fee_msat: AMOUNT_MSAT,
					cltv_expiry_delta: 104 + 39,
				}],
				hops: blinded_path.blinded_hops().to_vec(),
				blinding_point: blinded_path.blinding_point(),
				excess_final_cltv_expiry_delta: 39,
				final_value_msat: AMOUNT_MSAT,
			}),
		}],
		route_params: None,
	};
	send(&nodes, &route, payment_hash, RecipientOnionFields::spontaneous_empty(AMOUNT_MSAT), None);
	let offer = forward(&nodes);
	let offered = check_offer(&nodes, &offer.add).unwrap();
	assert_eq!(offered.onion_amount_msat, AMOUNT_MSAT);
	assert_eq!(offered.payment_secret, Some(payment_secret));

	let made = offered.failure(LocalHTLCFailureReason::TemporaryNodeFailure).unwrap();
	add(&nodes, &offer);
	let events = wallet.node.get_and_clear_pending_events();
	assert!(matches!(events[..], [Event::PaymentClaimable { .. }]), "{:?}", events);
	wallet.node.fail_htlc_backwards_with_reason(&payment_hash, FailureCode::TemporaryNodeFailure);
	let (failure, _, _) = take_failure(&nodes);
	assert_eq!(made, failure);
}

#[test]
fn offered_htlc_accepted_before_that_cannot_join_the_parts_held_is_left_out() {
	// An offer was accepted alone. A part with another total has arrived since, so the
	// offer's HTLC would now be failed. A further part of what is held is checked with that
	// offer still passed: the offer's failure is not the answer, and the part is accepted.
	network!(nodes, chanmon_cfgs);
	create_announced_chan_between_nodes(&nodes, PAYER, WALLET);
	let (_, payment_hash, payment_secret) = invoice(&nodes);
	let fields = |total_msat| RecipientOnionFields::secret_only(payment_secret, total_msat);
	let stale_offer = send_direct(&nodes, payment_hash, fields(4 * AMOUNT_MSAT), None);
	let stale = check_offer_from(&nodes, PAYER, &stale_offer.add, &[]).unwrap();

	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	receive_first(&nodes, &route, payment_hash, fields(3 * AMOUNT_MSAT), None);
	assert!(nodes[WALLET].node.get_and_clear_pending_events().is_empty());
	assert!(check_offer_from(&nodes, PAYER, &stale_offer.add, &[]).is_err());

	send(&nodes, &route, payment_hash, fields(3 * AMOUNT_MSAT), None);
	let offer = forward(&nodes);
	let alone = check_offer_from(&nodes, PROVIDER, &offer.add, &[]).unwrap();
	assert_eq!(check_offer_from(&nodes, PROVIDER, &offer.add, &[&stale]), Ok(alone));
}

#[test]
fn offered_htlc_names_no_expiry_time_for_a_secret_that_is_the_senders() {
	// A spontaneous payment may carry a payment secret, which is then the sender's and binds
	// nothing: no expiry time is read from it, and no final delta.
	network!(nodes, chanmon_cfgs);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	let preimage = PaymentPreimage([42; 32]);
	let payment_hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
	// A secret that, read as one of the wallet's, would give an expiry time.
	let wallet_key = nodes[WALLET].keys_manager.get_expanded_key();
	let reads_as_ours = |byte: &u8| {
		crate::ln::inbound_payment::bounds(PaymentSecret([*byte; 32]), &wallet_key).is_some()
	};
	let payment_secret = PaymentSecret([(0..=255).find(reads_as_ours).unwrap(); 32]);
	send(&nodes, &route, payment_hash, secret_only(payment_secret), Some(preimage));
	let offer = forward(&nodes);
	let offered = check_offer(&nodes, &offer.add).unwrap();
	assert_eq!(offered.payment_secret, Some(payment_secret));
	assert_eq!(offered.payment_expiry_time(), None);
	assert_eq!(offered.last_height(), offer.add.cltv_expiry - HTLC_FAIL_BACK_BUFFER - 2);
}
