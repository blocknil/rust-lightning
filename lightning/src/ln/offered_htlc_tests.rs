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
	BlindedPaymentPath, Bolt12OfferContext, Bolt12RefundContext, DummyTlvs, PaymentConstraints,
	PaymentContext, ReceiveTlvs,
};
use crate::chain::channelmonitor::HTLC_FAIL_BACK_BUFFER;
use crate::chain::ChannelMonitorUpdateStatus;
use crate::events::Event;
use crate::ln::blinded_payment_tests::blinded_payment_path;
use crate::ln::channelmanager::{
	FailureCode, HTLCForwardInfo, HTLCSource, OfferedHtlc, OfferedHtlcFailure, OfferedPaymentKind,
	PaymentId, PendingAddHTLCInfo, PendingHTLCInfo, MPP_TIMEOUT_TICKS,
};
use crate::ln::functional_test_utils::*;
use crate::ln::msgs::{self, BaseMessageHandler, ChannelMessageHandler};
use crate::ln::onion_utils::{self, LocalHTLCFailureReason};
use crate::ln::outbound_payment::RecipientOnionFields;
use crate::ln::types::ChannelId;
use crate::offers::invoice_request::InvoiceRequestFields;
use crate::offers::offer::OfferId;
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
	send_from(nodes, PAYER, route, payment_hash, onion, keysend_preimage, None)
}

/// As [`send`], from `sender`, and with the onion's session key given if it is not to be a
/// new one.
fn send_from(
	nodes: &[Node<'_, '_, '_>], sender: usize, route: &Route, payment_hash: PaymentHash,
	onion: RecipientOnionFields, keysend_preimage: Option<PaymentPreimage>,
	session_key: Option<SecretKey>,
) -> SecretKey {
	use crate::sign::EntropySource;
	let payer = &nodes[sender];
	let payment_id = PaymentId(payer.keys_manager.backing.get_secure_random_bytes());
	let mut session_privs = payer
		.node
		.test_add_new_pending_payment(payment_hash, onion.clone(), payment_id, route)
		.unwrap();
	if let Some(session_key) = session_key {
		session_privs[0] = session_key.secret_bytes();
	}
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

/// As [`check_offer`], for an offer that `sender` makes, with the offers accepted before it,
/// all of which still pass.
fn check_offer_from(
	nodes: &[Node<'_, '_, '_>], sender: usize, add: &msgs::UpdateAddHTLC, accepted: &[&OfferedHtlc],
) -> Result<OfferedHtlc, OfferedHtlcFailure> {
	let (result, no_longer_passing) = check_offer_with(nodes, sender, add, accepted);
	assert_eq!(no_longer_passing, Vec::new());
	result
}

/// As [`check_offer_from`], with the offers accepted before that no longer pass.
fn check_offer_with(
	nodes: &[Node<'_, '_, '_>], sender: usize, add: &msgs::UpdateAddHTLC, accepted: &[&OfferedHtlc],
) -> (Result<OfferedHtlc, OfferedHtlcFailure>, Vec<(usize, OfferedHtlcFailure)>) {
	unchanged(nodes, add.payment_hash, || {
		nodes[WALLET].node.check_offered_htlc(
			&id(nodes, sender),
			add.amount_msat,
			add.payment_hash,
			add.cltv_expiry,
			add.onion_routing_packet.clone(),
			add.blinding_point,
			accepted,
		)
	})
}

/// The wallet checks offers it accepted once more. As a check of an offer, this must leave
/// the wallet as it was.
fn recheck(
	nodes: &[Node<'_, '_, '_>], offers: &[&OfferedHtlc],
) -> Vec<(usize, OfferedHtlcFailure)> {
	let payment_hash = offers.first().map(|offer| offer.payment_hash());
	unchanged(nodes, payment_hash.unwrap_or(PaymentHash([0; 32])), || {
		nodes[WALLET].node.recheck_offered_htlcs(offers)
	})
}

/// Runs `check` and asserts that it left the wallet as it was.
fn unchanged<R>(
	nodes: &[Node<'_, '_, '_>], payment_hash: PaymentHash, check: impl FnOnce() -> R,
) -> R {
	let wallet = &nodes[WALLET];
	wallet.node.get_and_clear_needs_persistence();
	let state = wallet.node.encode();
	let held = wallet.node.received_amount_msat(payment_hash);

	let result = check();

	assert!(!wallet.node.get_and_clear_needs_persistence());
	assert!(wallet.node.encode() == state, "the check changed the wallet's state");
	assert_eq!(wallet.node.received_amount_msat(payment_hash), held);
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
	assert_eq!(offered.payment_kind(), OfferedPaymentKind::Bolt11Invoice);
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
	assert_eq!(offered.payment_kind(), OfferedPaymentKind::Spontaneous);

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
		.0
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
	// Both paths are made for a refund.
	assert_eq!(offered.payment_kind(), OfferedPaymentKind::Bolt12Refund);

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

// Blocknil patch (bitcoin-wallet#541): the kind of payment an accepted offer names, from the
// blinded path's payment context, and the refusals that keep a payment over a blinded path from
// being taken for one to a path of ours.

/// The offer ID the paths below name.
const OFFER_ID: OfferId = OfferId([7; 32]);

fn offer_context() -> PaymentContext {
	PaymentContext::Bolt12Offer(Bolt12OfferContext {
		offer_id: OFFER_ID,
		invoice_request: InvoiceRequestFields {
			payer_signing_pubkey: crate::util::test_utils::pubkey(9),
			quantity: None,
			payer_note_truncated: None,
			human_readable_name: None,
			contact_secret: None,
			payer_bip_353_name: None,
		},
		payment_metadata: None,
	})
}

/// The payer sends `AMOUNT_MSAT` through the provider to a blinded path the wallet introduces,
/// with a dummy hop for the wallet to peel, carrying `context`. The path's receive data is
/// authenticated with the receive key of `authenticated_by`'s keys: the wallet's own, or
/// another node's. `keysend_preimage` makes the payment a keysend. Returns the offer the
/// provider makes the wallet.
fn offer_over_a_path(
	nodes: &[Node<'_, '_, '_>], chanmon_cfgs: &[TestChanMonCfg],
	channel_update: &msgs::UnsignedChannelUpdate, payment_hash: PaymentHash,
	payment_secret: PaymentSecret, context: PaymentContext, authenticated_by: usize,
	keysend_preimage: Option<PaymentPreimage>,
) -> Offer {
	let wallet_keys = &chanmon_cfgs[WALLET].keys_manager;
	let payee_tlvs = ReceiveTlvs {
		payment_secret,
		payment_constraints: PaymentConstraints {
			max_cltv_expiry: u32::MAX,
			htlc_minimum_msat: channel_update.htlc_minimum_msat,
		},
		payment_context: context,
	};
	let path = BlindedPaymentPath::new_with_dummy_hops(
		&[],
		id(nodes, WALLET),
		&[DummyTlvs::default()],
		chanmon_cfgs[authenticated_by].keys_manager.get_receive_auth_key(),
		payee_tlvs,
		u64::MAX,
		TEST_FINAL_CLTV as u16,
		wallet_keys,
		&Secp256k1::new(),
	)
	.unwrap();
	let route_params = RouteParameters::from_payment_params_and_value(
		PaymentParameters::blinded(vec![path]),
		AMOUNT_MSAT,
	);
	let route = get_route(&nodes[PAYER], &route_params).unwrap();
	let fields = RecipientOnionFields::spontaneous_empty(AMOUNT_MSAT);
	send(nodes, &route, payment_hash, fields, keysend_preimage);
	forward(nodes)
}

macro_rules! network_with_update {
	($nodes: ident, $chanmon_cfgs: ident, $channel_update: ident) => {
		let $chanmon_cfgs = create_chanmon_cfgs(3);
		let node_cfgs = create_node_cfgs(3, &$chanmon_cfgs);
		let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &[None, None, None]);
		let $nodes = create_network(3, &node_cfgs, &node_chanmgrs);
		create_announced_chan_between_nodes(&$nodes, PAYER, PROVIDER);
		let $channel_update =
			create_announced_chan_between_nodes(&$nodes, PROVIDER, WALLET).0.contents;
	};
}

/// An offer over a path made for one of our offers names that offer, and is received as a
/// payment to it.
#[test]
fn offered_htlc_names_the_offer_its_path_was_made_for() {
	network_with_update!(nodes, chanmon_cfgs, channel_update);
	let (_, payment_hash, payment_secret) = invoice(&nodes);
	let offer = offer_over_a_path(
		&nodes,
		&chanmon_cfgs,
		&channel_update,
		payment_hash,
		payment_secret,
		offer_context(),
		WALLET,
		None,
	);
	let offered = check_offer(&nodes, &offer.add).unwrap();
	assert_eq!(offered.payment_kind(), OfferedPaymentKind::Bolt12Offer { offer_id: OFFER_ID });
	// Printed, it names the kind (the offer ID is no secret).
	assert!(format!("{:?}", offered).contains("Bolt12Offer"));

	// The HTLC itself is received as a payment to that offer.
	add(&nodes, &offer);
	let events = nodes[WALLET].node.get_and_clear_pending_events();
	match &events[..] {
		[Event::PaymentClaimable {
			purpose: crate::events::PaymentPurpose::Bolt12OfferPayment { payment_context, .. },
			..
		}] => assert_eq!(payment_context.offer_id, OFFER_ID),
		_ => panic!("{:?}", events),
	}
}

/// A path whose receive data another node authenticated (here the provider, with its own
/// receive key) is not ours: the offer is refused with the failure the HTLC itself gets.
#[test]
fn offered_htlc_refused_for_receive_data_another_node_authenticated() {
	network_with_update!(nodes, chanmon_cfgs, channel_update);
	let (_, payment_hash, payment_secret) = invoice(&nodes);
	let offer = offer_over_a_path(
		&nodes,
		&chanmon_cfgs,
		&channel_update,
		payment_hash,
		payment_secret,
		offer_context(),
		PROVIDER,
		None,
	);
	// The wallet introduces the path, so the provider's add carries no `blinding_point`, and
	// receive data it can't authenticate doesn't decode: LDK answers as for any onion payload it
	// can't read, encrypted (upstream's behaviour, as for the HTLC itself).
	let (refusal, _) =
		assert_refused_as_the_htlc(&nodes, &offer, LocalHTLCFailureReason::InvalidOnionPayload);
	assert!(matches!(refusal, OfferedHtlcFailure::Fail { .. }), "{:?}", refusal);
}

/// A keysend over a path made for an offer (not an async one) is refused, as the HTLC would be:
/// a keysend can't stand for a payment to one of our offers.
#[test]
fn offered_htlc_refused_for_a_keysend_over_an_offers_path() {
	network_with_update!(nodes, chanmon_cfgs, channel_update);
	let (_, _, payment_secret) = invoice(&nodes);
	let preimage = PaymentPreimage([42; 32]);
	let payment_hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
	let offer = offer_over_a_path(
		&nodes,
		&chanmon_cfgs,
		&channel_update,
		payment_hash,
		payment_secret,
		offer_context(),
		WALLET,
		Some(preimage),
	);
	assert_refused_as_the_htlc(&nodes, &offer, LocalHTLCFailureReason::InvalidOnionBlinding);
}

// Offers of one payment checked against each other. The first part comes through the
// provider, the second straight from the payer on a channel the two have, so that both can be
// offered before either is added.

/// The payer sends one HTLC straight to the wallet. Not delivered: what the payer would offer.
fn send_direct(
	nodes: &[Node<'_, '_, '_>], payment_hash: PaymentHash, onion: RecipientOnionFields,
	keysend_preimage: Option<PaymentPreimage>,
) -> Offer {
	send_direct_from(nodes, PAYER, payment_hash, onion, keysend_preimage, None).0
}

/// A route of one hop from `sender` to the wallet.
fn direct_route(nodes: &[Node<'_, '_, '_>], sender: usize) -> Route {
	let payment_params = PaymentParameters::from_node_id(id(nodes, WALLET), TEST_FINAL_CLTV)
		.with_bolt11_features(nodes[WALLET].node.bolt11_invoice_features())
		.unwrap();
	let route_params = RouteParameters::from_payment_params_and_value(payment_params, AMOUNT_MSAT);
	let route = get_route(&nodes[sender], &route_params).unwrap();
	assert_eq!(route.paths.len(), 1);
	assert_eq!(route.paths[0].hops.len(), 1);
	route
}

/// As [`send_direct`], from `sender`, which has a channel with the wallet, and with the
/// onion's session key given if it is not to be a new one. Returns the session key too.
fn send_direct_from(
	nodes: &[Node<'_, '_, '_>], sender: usize, payment_hash: PaymentHash,
	onion: RecipientOnionFields, keysend_preimage: Option<PaymentPreimage>,
	session_key: Option<SecretKey>,
) -> (Offer, SecretKey) {
	let route = direct_route(nodes, sender);
	let session_key =
		send_from(nodes, sender, &route, payment_hash, onion, keysend_preimage, session_key);
	let mut event = SendEvent::from_node(&nodes[sender]);
	assert_eq!(event.node_id, id(nodes, WALLET));
	assert_eq!(event.msgs.len(), 1);
	(Offer { add: event.msgs.remove(0), commitment_signed: event.commitment_msg }, session_key)
}

/// An HTLC of `amount_msat` that `sender` could add to a channel with the wallet, with the
/// onion built from `session_key` for a sender at `height`. It is offered only: nothing is
/// sent, so any number of them can be open at once, of any amount.
fn offer_only(
	nodes: &[Node<'_, '_, '_>], payment_hash: PaymentHash, onion: &RecipientOnionFields,
	amount_msat: u64, session_key: &SecretKey, height: u32,
) -> msgs::UpdateAddHTLC {
	let mut path = direct_route(nodes, PAYER).paths.remove(0);
	path.hops[0].fee_msat = amount_msat;
	let (onion_routing_packet, onion_amount_msat, cltv_expiry) = onion_utils::create_payment_onion(
		&Secp256k1::new(),
		&path,
		session_key,
		onion,
		height,
		&payment_hash,
		&None,
		None,
		[7; 32],
	)
	.unwrap();
	assert_eq!(onion_amount_msat, amount_msat);
	msgs::UpdateAddHTLC {
		channel_id: ChannelId([0; 32]),
		htlc_id: 0,
		amount_msat,
		payment_hash,
		cltv_expiry,
		skimmed_fee_msat: None,
		onion_routing_packet,
		blinding_point: None,
		hold_htlc: None,
		accountable: None,
		custom_tlvs: Vec::new(),
	}
}

fn session_key(byte: u8) -> SecretKey {
	SecretKey::from_slice(&[byte; 32]).unwrap()
}

/// The payer adds the HTLC it offered to its channel with the wallet, and the wallet handles
/// it.
fn add_direct(nodes: &[Node<'_, '_, '_>], offer: &Offer) {
	add_direct_from(nodes, PAYER, offer)
}

fn add_direct_from(nodes: &[Node<'_, '_, '_>], sender: usize, offer: &Offer) {
	let wallet = &nodes[WALLET];
	wallet.node.handle_update_add_htlc(id(nodes, sender), &offer.add);
	do_commitment_signed_dance(wallet, &nodes[sender], &offer.commitment_signed, false, false);
	while wallet.node.needs_pending_htlc_processing() {
		wallet.node.process_pending_htlc_forwards();
	}
}

/// The failure the wallet has for the HTLC the payer added straight to it, with the code and
/// data the payer reads.
fn take_failure_direct(nodes: &[Node<'_, '_, '_>]) -> (OfferedHtlcFailure, u16, Vec<u8>) {
	take_failure_direct_from(nodes, PAYER)
}

fn take_failure_direct_from(
	nodes: &[Node<'_, '_, '_>], sender: usize,
) -> (OfferedHtlcFailure, u16, Vec<u8>) {
	let (payer, wallet) = (&nodes[sender], &nodes[WALLET]);
	while wallet.node.needs_pending_htlc_processing() {
		wallet.node.process_pending_htlc_forwards();
	}
	let events = wallet.node.get_and_clear_pending_events();
	assert_eq!(events.len(), 1, "{:?}", events);
	assert!(matches!(events[0], Event::HTLCHandlingFailed { .. }), "{:?}", events);
	check_added_monitors(wallet, 1);
	let updates = get_htlc_update_msgs(wallet, &id(nodes, sender));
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

/// The kind is the checked offer's own, never that of an offer accepted before it: here a
/// keysend of another hash is accepted first, and the invoice payment checked after it is
/// still named a BOLT 11 one (review L2: red if the kind were read by the first offer's hash).
#[test]
fn offered_htlc_names_its_own_kind_after_an_offer_of_another_payment() {
	network!(nodes, chanmon_cfgs);
	create_announced_chan_between_nodes(&nodes, PAYER, WALLET);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	let preimage = PaymentPreimage([42; 32]);
	let keysend_hash = PaymentHash(Sha256::hash(&preimage.0).to_byte_array());
	let fields = RecipientOnionFields::spontaneous_empty(AMOUNT_MSAT);
	send(&nodes, &route, keysend_hash, fields, Some(preimage));
	let keysend_offer = forward(&nodes);
	let (_, payment_hash, payment_secret) = invoice(&nodes);
	let invoice_offer = send_direct(&nodes, payment_hash, secret_only(payment_secret), None);

	let keysend = check_offer_from(&nodes, PROVIDER, &keysend_offer.add, &[]).unwrap();
	assert_eq!(keysend.payment_kind(), OfferedPaymentKind::Spontaneous);
	let checked = check_offer_from(&nodes, PAYER, &invoice_offer.add, &[&keysend]).unwrap();
	assert_eq!(checked.payment_kind(), OfferedPaymentKind::Bolt11Invoice);
}

#[test]
fn offered_htlc_accepted_before_counts_as_often_as_it_is_given() {
	// Every offer passed counts as an HTLC of its own. Given twice, the first half here is
	// two halves, the total is reached, and the second offer comes after it and is refused;
	// so it is with the offer being checked among those passed.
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
	let refused = Err(wallet.node.offered_htlc_payment_details_failure(&second));

	let twice = check_offer_from(&nodes, PAYER, &second_offer.add, &[&first, &first]);
	assert_eq!(twice, refused);
	let with_itself = check_offer_from(&nodes, PAYER, &second_offer.add, &[&first, &second]);
	assert_eq!(with_itself, refused);
	// Given twice with nothing to check them against, the second of the two is the one
	// that no longer passes: three halves.
	let third_half = wallet.node.offered_htlc_payment_details_failure(&first);
	assert_eq!(recheck(&nodes, &[&first, &second, &first]), vec![(2, third_half)]);
	assert_eq!(recheck(&nodes, &[&first, &second]), Vec::new());
	assert_eq!(recheck(&nodes, &[]), Vec::new());

	// The first HTLC arrives while its offer is still passed. It counts twice, as the part
	// that is held and as the offer: the total is reached, and the second offer is refused
	// and, among those passed, named. Without the first offer the second completes the
	// payment.
	add(&nodes, &first_offer);
	assert!(wallet.node.get_and_clear_pending_events().is_empty());
	let held = Some((AMOUNT_MSAT, total_msat, payment_secret));
	assert_eq!(wallet.node.received_amount_msat(payment_hash), held);
	assert_eq!(check_offer_from(&nodes, PAYER, &second_offer.add, &[&first]), refused);
	let second_named = wallet.node.offered_htlc_payment_details_failure(&second);
	assert_eq!(recheck(&nodes, &[&first, &second]), vec![(1, second_named)]);
	assert_eq!(check_offer_from(&nodes, PAYER, &second_offer.add, &[]).as_ref(), Ok(&second));
	assert_eq!(recheck(&nodes, &[&second]), Vec::new());

	add_direct(&nodes, &second_offer);
	expect_payment_claimable!(wallet, payment_hash, payment_secret, total_msat);
}

#[test]
fn offered_htlc_accepted_before_and_no_longer_acceptable_is_named() {
	// An offer that was accepted and has come too close to its expiry since would be failed
	// if it were added. It does not count: an offer of the whole payment made after it is
	// accepted, where it would be refused as coming after the total. And it is named, with
	// the failure its HTLC then gets, whatever the answer to the offer being checked is.
	network!(nodes, chanmon_cfgs);
	create_announced_chan_between_nodes(&nodes, PAYER, WALLET);
	let (_, payment_hash, payment_secret) = invoice(&nodes);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	send(&nodes, &route, payment_hash, secret_only(payment_secret), None);
	let first_offer = forward(&nodes);
	let first = check_offer_from(&nodes, PROVIDER, &first_offer.add, &[]).unwrap();
	assert_eq!(recheck(&nodes, &[&first]), Vec::new());

	let blocks = first.last_height() + 1 - wallet_height(&nodes);
	connect_blocks(&nodes[PAYER], blocks);
	connect_blocks(&nodes[WALLET], blocks);
	let too_late = check_offer_from(&nodes, PROVIDER, &first_offer.add, &[]).unwrap_err();
	assert_eq!(recheck(&nodes, &[&first]), vec![(0, too_late.clone())]);
	// Beside a refusal, and beside one made when the offer is read.
	let (again, no_longer_passing) =
		check_offer_with(&nodes, PROVIDER, &first_offer.add, &[&first, &first]);
	assert_eq!(again, Err(too_late.clone()));
	assert_eq!(no_longer_passing, vec![(0, too_late.clone()), (1, too_late.clone())]);

	let second_offer = send_direct(&nodes, payment_hash, secret_only(payment_secret), None);
	assert!(second_offer.add.cltv_expiry > first_offer.add.cltv_expiry);
	let (second, no_longer_passing) = check_offer_with(&nodes, PAYER, &second_offer.add, &[&first]);
	let second = second.unwrap();
	assert_eq!(no_longer_passing, vec![(0, too_late.clone())]);
	// Those named come in the order of their index, whatever each failed at: the second
	// offer given once more is past the total when it is added, and the first is too late
	// when it is read, which is found before.
	let past_the_total = nodes[WALLET].node.offered_htlc_payment_details_failure(&second);
	assert_eq!(
		recheck(&nodes, &[&second, &second, &first]),
		vec![(1, past_the_total), (2, too_late.clone())]
	);

	// The first HTLC, added now, gets that failure.
	add(&nodes, &first_offer);
	let (failure, code, _) = take_failure(&nodes);
	assert_eq!(too_late, failure);
	assert_eq!(code, LocalHTLCFailureReason::PaymentClaimBuffer.failure_code());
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
fn offered_htlc_accepted_before_that_cannot_join_the_parts_held_is_named() {
	// The case of the re-check. An offer was accepted alone, as most of a payment. The payer
	// then sends a small part with another total, which the wallet holds, so the offer's
	// HTLC would now be failed. A further part of what is held is offered and checked with
	// the first offer passed: it is accepted, and the first offer is named with the failure
	// its HTLC gets. A caller that went on counting the first offer would buy for a payment
	// that fails.
	network!(nodes, chanmon_cfgs);
	create_announced_chan_between_nodes(&nodes, PAYER, WALLET);
	let (_, payment_hash, payment_secret) = invoice(&nodes);
	let fields = |total_msat| RecipientOnionFields::secret_only(payment_secret, total_msat);
	let stale_offer = send_direct(&nodes, payment_hash, fields(4 * AMOUNT_MSAT), None);
	let stale = check_offer_from(&nodes, PAYER, &stale_offer.add, &[]).unwrap();

	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	receive_first(&nodes, &route, payment_hash, fields(3 * AMOUNT_MSAT), None);
	assert!(nodes[WALLET].node.get_and_clear_pending_events().is_empty());
	let cannot_join = check_offer_from(&nodes, PAYER, &stale_offer.add, &[]).unwrap_err();

	send(&nodes, &route, payment_hash, fields(3 * AMOUNT_MSAT), None);
	let offer = forward(&nodes);
	let alone = check_offer_from(&nodes, PROVIDER, &offer.add, &[]).unwrap();
	let (checked, no_longer_passing) = check_offer_with(&nodes, PROVIDER, &offer.add, &[&stale]);
	assert_eq!(checked.as_ref(), Ok(&alone));
	assert_eq!(no_longer_passing, vec![(0, cannot_join.clone())]);
	// Checked once more before the purchase, in either order.
	assert_eq!(recheck(&nodes, &[&stale, &alone]), vec![(0, cannot_join.clone())]);
	assert_eq!(recheck(&nodes, &[&alone, &stale]), vec![(1, cannot_join.clone())]);
	assert_eq!(recheck(&nodes, &[&alone]), Vec::new());

	// The HTLC of the first offer, added now, gets that failure.
	add_direct(&nodes, &stale_offer);
	let (failure, code, data) = take_failure_direct(&nodes);
	assert_eq!(cannot_join, failure);
	assert_eq!(code, LocalHTLCFailureReason::IncorrectPaymentDetails.failure_code());
	assert_eq!(data, payment_details_data(AMOUNT_MSAT, wallet_height(&nodes)));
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

/// Two offers of one payment that cannot be parts of it, the second having an even custom TLV
/// the first lacks. `one_key`: the payer builds both onions from one session key, so that the
/// wallet shares one secret with both. Either way each offer is refused when the other is
/// passed, and the second with what its HTLC gets when both are added.
fn do_two_offers_of_one_session_key(one_key: bool) {
	use crate::ln::outbound_payment::RecipientCustomTlvs;
	network!(nodes, chanmon_cfgs);
	create_announced_chan_between_nodes(&nodes, PAYER, WALLET);
	let wallet = &nodes[WALLET];
	let total_msat = 2 * AMOUNT_MSAT;
	let (_, payment_hash, payment_secret) = invoice(&nodes);
	let plain = RecipientOnionFields::secret_only(payment_secret, total_msat);
	let custom_tlvs = RecipientCustomTlvs::new(vec![(65536, vec![1])]).unwrap();
	let with_tlv = plain.clone().with_custom_tlvs(custom_tlvs);
	// The key is the second onion's own, so that the payer can read the second's failure.
	let (second_offer, key) = send_direct_from(&nodes, PAYER, payment_hash, with_tlv, None, None);
	let key = Some(key).filter(|_| one_key);
	let (first_offer, _) = send_direct_from(&nodes, PROVIDER, payment_hash, plain, None, key);
	let onion_key = |offer: &Offer| offer.add.onion_routing_packet.public_key;
	assert_eq!(onion_key(&first_offer) == onion_key(&second_offer), one_key);

	let first = check_offer_from(&nodes, PROVIDER, &first_offer.add, &[]).unwrap();
	let second = check_offer_from(&nodes, PAYER, &second_offer.add, &[]).unwrap();
	let second_checked = check_offer_from(&nodes, PAYER, &second_offer.add, &[&first]);
	let first_checked = check_offer_from(&nodes, PROVIDER, &first_offer.add, &[&second]);
	assert_eq!(first_checked, Err(wallet.node.offered_htlc_payment_details_failure(&first)));
	let second_no_longer_passes = wallet.node.offered_htlc_payment_details_failure(&second);
	assert_eq!(recheck(&nodes, &[&first, &second]), vec![(1, second_no_longer_passes)]);

	add_direct_from(&nodes, PROVIDER, &first_offer);
	assert!(wallet.node.get_and_clear_pending_events().is_empty());
	add_direct(&nodes, &second_offer);
	let (failure, code, data) = take_failure_direct(&nodes);
	assert_eq!(second_checked, Err(failure));
	assert_eq!(code, LocalHTLCFailureReason::IncorrectPaymentDetails.failure_code());
	assert_eq!(data, payment_details_data(AMOUNT_MSAT, wallet_height(&nodes)));
}

#[test]
fn offered_htlcs_of_two_session_keys_are_checked_against_each_other() {
	do_two_offers_of_one_session_key(false);
}

#[test]
fn offered_htlcs_of_one_session_key_are_checked_against_each_other() {
	do_two_offers_of_one_session_key(true);
}

/// The wallet holds one half of a payment, which came from the provider. The provider offers
/// the other half, which is accepted and stays open, and then the payer offers a third part,
/// after the total. `one_key`: the second offer's onion is built from the session key of the
/// part held, with the same amount and expiry, so that nothing tells the offer from the part
/// held but that it is another HTLC. Either way the offer counts beside the part held, and the
/// third is refused with the second passed, with what its HTLC gets when all three are added.
fn do_offer_after_one_with_the_session_key_of_a_part_held(one_key: bool) {
	network!(nodes, chanmon_cfgs);
	create_announced_chan_between_nodes(&nodes, PAYER, WALLET);
	let wallet = &nodes[WALLET];
	let total_msat = 2 * AMOUNT_MSAT;
	let (_, payment_hash, payment_secret) = invoice(&nodes);
	let fields = RecipientOnionFields::secret_only(payment_secret, total_msat);
	let (held_offer, key) =
		send_direct_from(&nodes, PROVIDER, payment_hash, fields.clone(), None, None);
	add_direct_from(&nodes, PROVIDER, &held_offer);
	assert!(wallet.node.get_and_clear_pending_events().is_empty());
	let held = Some((AMOUNT_MSAT, total_msat, payment_secret));
	assert_eq!(wallet.node.received_amount_msat(payment_hash), held);

	let key = Some(key).filter(|_| one_key);
	let (second_offer, _) =
		send_direct_from(&nodes, PROVIDER, payment_hash, fields.clone(), None, key);
	let onion_key = |offer: &Offer| offer.add.onion_routing_packet.public_key;
	assert_eq!(onion_key(&held_offer) == onion_key(&second_offer), one_key);
	assert_eq!(held_offer.add.amount_msat, second_offer.add.amount_msat);
	assert_eq!(held_offer.add.cltv_expiry, second_offer.add.cltv_expiry);
	let second = check_offer_from(&nodes, PROVIDER, &second_offer.add, &[]).unwrap();
	let (third_offer, _) = send_direct_from(&nodes, PAYER, payment_hash, fields, None, None);
	let third_checked = check_offer_from(&nodes, PAYER, &third_offer.add, &[&second]);
	assert!(third_checked.is_err());
	// Checked once more before a purchase, the third is the one that does not pass.
	let third = check_offer_from(&nodes, PAYER, &third_offer.add, &[]).unwrap();
	let third_named = wallet.node.offered_htlc_payment_details_failure(&third);
	assert_eq!(recheck(&nodes, &[&second, &third]), vec![(1, third_named)]);

	add_direct_from(&nodes, PROVIDER, &second_offer);
	expect_payment_claimable!(wallet, payment_hash, payment_secret, total_msat);
	add_direct(&nodes, &third_offer);
	let (failure, code, data) = take_failure_direct(&nodes);
	assert_eq!(third_checked, Err(failure));
	assert_eq!(code, LocalHTLCFailureReason::IncorrectPaymentDetails.failure_code());
	assert_eq!(data, payment_details_data(AMOUNT_MSAT, wallet_height(&nodes)));
}

#[test]
fn offered_htlc_refused_after_an_offer_and_a_part_held_of_two_session_keys() {
	do_offer_after_one_with_the_session_key_of_a_part_held(false);
}

#[test]
fn offered_htlc_refused_after_an_offer_equal_to_a_part_held() {
	do_offer_after_one_with_the_session_key_of_a_part_held(true);
}

#[test]
fn offered_htlcs_equal_to_parts_held_each_count_beside_them() {
	// The payer sends the same HTLC twice, a third of a payment each time: one session key,
	// amount and expiry. The wallet holds both as parts. An offer equal to them is one more
	// HTLC each time it is passed, however many equal parts are held.
	network!(nodes, chanmon_cfgs);
	create_announced_chan_between_nodes(&nodes, PAYER, WALLET);
	let wallet = &nodes[WALLET];
	let total_msat = 3 * AMOUNT_MSAT;
	let (_, payment_hash, payment_secret) = invoice(&nodes);
	let fields = RecipientOnionFields::secret_only(payment_secret, total_msat);
	let (held_offer, key) =
		send_direct_from(&nodes, PAYER, payment_hash, fields.clone(), None, None);
	let equal = check_offer_from(&nodes, PAYER, &held_offer.add, &[]).unwrap();
	add_direct(&nodes, &held_offer);
	assert!(wallet.node.get_and_clear_pending_events().is_empty());

	let height = held_offer.add.cltv_expiry - TEST_FINAL_CLTV;
	let last_add = offer_only(&nodes, payment_hash, &fields, AMOUNT_MSAT, &session_key(21), height);
	let last = check_offer_from(&nodes, PAYER, &last_add, &[]).unwrap();
	let refused = Err(wallet.node.offered_htlc_payment_details_failure(&last));
	// One part held: with the equal offer once, the last completes the payment; with it
	// twice, the total is reached before the last.
	assert_eq!(check_offer_from(&nodes, PAYER, &last_add, &[&equal]), Ok(last.clone()));
	assert_eq!(check_offer_from(&nodes, PAYER, &last_add, &[&equal, &equal]), refused);

	// The same HTLC once more: two parts held.
	let (again_offer, _) = send_direct_from(&nodes, PAYER, payment_hash, fields, None, Some(key));
	assert_eq!(again_offer.add.cltv_expiry, held_offer.add.cltv_expiry);
	add_direct(&nodes, &again_offer);
	assert!(wallet.node.get_and_clear_pending_events().is_empty());
	let held = Some((2 * AMOUNT_MSAT, total_msat, payment_secret));
	assert_eq!(wallet.node.received_amount_msat(payment_hash), held);
	assert_eq!(check_offer_from(&nodes, PAYER, &last_add, &[]), Ok(last));
	assert_eq!(check_offer_from(&nodes, PAYER, &last_add, &[&equal]), refused);
}

#[test]
fn offered_htlc_counts_beside_a_part_held_for_less_than_its_onion_gives() {
	// The wallet holds one half of a payment, which came in short of its onion's amount by a
	// fee the provider skimmed. It counts for what its onion says: an offer of the other
	// half reaches the total, and a part offered after it is refused.
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let mut wallet_config = test_default_channel_config();
	wallet_config.channel_config.accept_underpaying_htlcs = true;
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &[None, None, Some(wallet_config)]);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);
	create_announced_chan_between_nodes(&nodes, PAYER, PROVIDER);
	create_announced_chan_between_nodes(&nodes, PROVIDER, WALLET);
	create_announced_chan_between_nodes(&nodes, PAYER, WALLET);
	let wallet = &nodes[WALLET];
	let total_msat = 2 * AMOUNT_MSAT;
	let skimmed_msat = 1_000;
	let (_, payment_hash, payment_secret) = invoice(&nodes);
	let fields = RecipientOnionFields::secret_only(payment_secret, total_msat);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	send(&nodes, &route, payment_hash, fields.clone(), None);
	let held_offer = forward_with(
		&nodes,
		|_| {},
		|forward| {
			forward.outgoing_amt_msat -= skimmed_msat;
			forward.skimmed_fee_msat = Some(skimmed_msat);
		},
	);
	assert_eq!(held_offer.add.amount_msat, AMOUNT_MSAT - skimmed_msat);
	add(&nodes, &held_offer);
	assert!(wallet.node.get_and_clear_pending_events().is_empty());
	let held = Some((AMOUNT_MSAT, total_msat, payment_secret));
	assert_eq!(wallet.node.received_amount_msat(payment_hash), held);

	let height = wallet_height(&nodes) + 1;
	let offer =
		|key| offer_only(&nodes, payment_hash, &fields, AMOUNT_MSAT, &session_key(key), height);
	let (other_half_add, after_add) = (offer(21), offer(22));
	let other_half = check_offer_from(&nodes, PAYER, &other_half_add, &[]).unwrap();
	let after = check_offer_from(&nodes, PAYER, &after_add, &[]).unwrap();
	let refused = Err(wallet.node.offered_htlc_payment_details_failure(&after));
	assert_eq!(check_offer_from(&nodes, PAYER, &after_add, &[&other_half]), refused);
}

#[test]
fn offered_htlc_amounts_are_bounded() {
	// The amount offered is the peer's to name. Whatever it names, the check answers and
	// does not overflow: an offer that alone, with the parts held or with the offers before
	// it comes to 21 million bitcoin or more is refused, or named.
	network!(nodes, chanmon_cfgs);
	create_announced_chan_between_nodes(&nodes, PAYER, WALLET);
	let wallet = &nodes[WALLET];
	let total_msat = 2 * AMOUNT_MSAT;
	let (_, payment_hash, payment_secret) = invoice(&nodes);
	let fields = RecipientOnionFields::secret_only(payment_secret, total_msat);
	let height = wallet_height(&nodes) + 1;
	// The onions give `AMOUNT_MSAT`; the offers carry more.
	let offer = |amount_msat: u64, key| {
		let mut add =
			offer_only(&nodes, payment_hash, &fields, AMOUNT_MSAT, &session_key(key), height);
		add.amount_msat = amount_msat;
		add
	};
	let refused_alone = |amount_msat| {
		let (answer, named) = check_offer_with(&nodes, PAYER, &offer(amount_msat, 21), &[]);
		assert_eq!(named, Vec::new());
		matches!(answer, Err(OfferedHtlcFailure::Fail { .. }))
	};
	assert!(refused_alone(u64::MAX));
	assert!(refused_alone(1 << 63));
	assert!(refused_alone(msgs::MAX_VALUE_MSAT));
	assert!(check_offer_from(&nodes, PAYER, &offer(msgs::MAX_VALUE_MSAT - 1, 21), &[]).is_ok());
	let most_add = offer(msgs::MAX_VALUE_MSAT - AMOUNT_MSAT, 22);
	let most = check_offer_from(&nodes, PAYER, &most_add, &[]).unwrap();

	// With offers before it. The one refused gets `incorrect_or_unknown_payment_details`
	// for its own amount.
	let one_add = offer(AMOUNT_MSAT, 23);
	let one = check_offer_from(&nodes, PAYER, &one_add, &[]).unwrap();
	let one_refused = wallet.node.offered_htlc_payment_details_failure(&one);
	assert_eq!(check_offer_from(&nodes, PAYER, &one_add, &[&most]), Err(one_refused.clone()));
	let most_refused = wallet.node.offered_htlc_payment_details_failure(&most);
	assert_eq!(check_offer_from(&nodes, PAYER, &most_add, &[&one]), Err(most_refused.clone()));
	assert_eq!(recheck(&nodes, &[&most, &one]), vec![(1, one_refused.clone())]);
	let (answer, named) = check_offer_with(&nodes, PAYER, &offer(1 << 63, 24), &[&most, &one]);
	assert!(answer.is_err());
	assert_eq!(named, vec![(1, one_refused)]);
	// Many of them: every one after the first is named, and nothing overflows.
	let many = vec![&most; 64];
	let named = recheck(&nodes, &many);
	let all_but_the_first: Vec<_> = (1..64).map(|index| (index, most_refused.clone())).collect();
	assert_eq!(named, all_but_the_first);
	let (answer, named) = check_offer_with(&nodes, PAYER, &most_add, &many);
	assert_eq!(answer, Err(most_refused));
	assert_eq!(named, all_but_the_first);

	// With a part held: its amount is in the sum.
	let (held_offer, _) = send_direct_from(&nodes, PAYER, payment_hash, fields.clone(), None, None);
	add_direct(&nodes, &held_offer);
	assert!(wallet.node.get_and_clear_pending_events().is_empty());
	let rest_msat = msgs::MAX_VALUE_MSAT - AMOUNT_MSAT;
	assert!(check_offer_from(&nodes, PAYER, &offer(rest_msat - 1, 25), &[]).is_ok());
	assert!(check_offer_from(&nodes, PAYER, &offer(rest_msat, 25), &[]).is_err());
}

#[test]
fn offered_htlcs_that_come_to_more_than_the_total_pass_in_the_order_of_the_parts() {
	// Three offers of 600, 300 and 600 for a payment of 1000. The part that reaches the total
	// is accepted though it goes beyond it, and a part after the total is refused. So the
	// three pass in the order 600, 300, 600, and the 300 does not pass after the two 600s.
	network!(nodes, chanmon_cfgs);
	create_announced_chan_between_nodes(&nodes, PAYER, WALLET);
	let wallet = &nodes[WALLET];
	let total_msat = 1_000_000;
	let (_, payment_hash, payment_secret) =
		get_payment_preimage_hash(wallet, Some(total_msat), None);
	let fields = RecipientOnionFields::secret_only(payment_secret, total_msat);
	let height = wallet_height(&nodes) + 1;
	let offer = |amount_msat, key| {
		let add = offer_only(&nodes, payment_hash, &fields, amount_msat, &session_key(key), height);
		let alone = check_offer_from(&nodes, PAYER, &add, &[]).unwrap();
		(add, alone)
	};
	let (a_add, a) = offer(600_000, 21);
	let (b_add, b) = offer(300_000, 22);
	let (c_add, c) = offer(600_000, 23);
	let check = |add, accepted: &[&OfferedHtlc]| check_offer_from(&nodes, PAYER, add, accepted);
	let b_refused = wallet.node.offered_htlc_payment_details_failure(&b);

	// As they are accepted one after the other.
	assert_eq!(check(&b_add, &[&a]), Ok(b.clone()));
	assert_eq!(check(&c_add, &[&a, &b]), Ok(c.clone()));
	assert_eq!(recheck(&nodes, &[&a, &b, &c]), Vec::new());
	// The last in each of the other orders.
	assert_eq!(check(&c_add, &[&b, &a]), Ok(c.clone()));
	assert_eq!(check(&a_add, &[&b, &c]), Ok(a.clone()));
	assert_eq!(check(&a_add, &[&c, &b]), Ok(a.clone()));
	assert_eq!(check(&b_add, &[&a, &c]), Err(b_refused.clone()));
	assert_eq!(check(&b_add, &[&c, &a]), Err(b_refused.clone()));
	assert_eq!(recheck(&nodes, &[&b, &a, &c]), Vec::new());
	assert_eq!(recheck(&nodes, &[&b, &c, &a]), Vec::new());
	assert_eq!(recheck(&nodes, &[&c, &b, &a]), Vec::new());
	assert_eq!(recheck(&nodes, &[&a, &c, &b]), vec![(2, b_refused.clone())]);
	assert_eq!(recheck(&nodes, &[&c, &a, &b]), vec![(2, b_refused.clone())]);
	// An offer after two that are past the total is refused, and the two still pass.
	let (d_add, d) = offer(100_000, 24);
	assert_eq!(
		check_offer_with(&nodes, PAYER, &d_add, &[&a, &c]),
		(Err(wallet.node.offered_htlc_payment_details_failure(&d)), Vec::new())
	);
}

#[test]
fn offered_htlcs_that_come_to_all_the_bitcoin_there_is_are_refused() {
	// Two offers of half of 21 million bitcoin each, for a payment of that total. Each is
	// accepted alone. Together they reach the total, which would complete the payment, but
	// offers that come to as much as there is are refused: by the bound the check puts on
	// the amounts offered, before the receive path's own rule on the sum of the onions'
	// amounts sees them, and with the failure that rule gives.
	network!(nodes, chanmon_cfgs);
	create_announced_chan_between_nodes(&nodes, PAYER, WALLET);
	let wallet = &nodes[WALLET];
	let total_msat = msgs::MAX_VALUE_MSAT;
	let half_msat = total_msat / 2;
	assert_eq!(2 * half_msat, total_msat);
	let (_, payment_hash, payment_secret) = get_payment_preimage_hash(wallet, None, None);
	let fields = RecipientOnionFields::secret_only(payment_secret, total_msat);
	let height = wallet_height(&nodes) + 1;
	let offer = |amount_msat, key| {
		let add = offer_only(&nodes, payment_hash, &fields, amount_msat, &session_key(key), height);
		let alone = check_offer_from(&nodes, PAYER, &add, &[]).unwrap();
		(add, alone)
	};
	let (first_add, first) = offer(half_msat, 21);
	let (second_add, second) = offer(half_msat, 22);
	let second_refused = wallet.node.offered_htlc_payment_details_failure(&second);
	assert_eq!(check_offer_from(&nodes, PAYER, &second_add, &[&first]), Err(second_refused));
	let first_refused = wallet.node.offered_htlc_payment_details_failure(&first);
	assert_eq!(check_offer_from(&nodes, PAYER, &first_add, &[&second]), Err(first_refused));
	// One msat less, and the two are parts of a payment that is not complete.
	let (less_add, less) = offer(half_msat - 1, 23);
	assert_eq!(check_offer_from(&nodes, PAYER, &less_add, &[&first]), Ok(less));
}

#[test]
fn offered_htlc_to_forward_is_checked_as_coming_in_on_an_unannounced_channel() {
	// A wallet that holds forwards between two announced channels for interception. Its
	// channel with the provider is not announced, so an HTLC to forward to a peer that is
	// offline is not held but failed, and the offer gets that failure. Were the channel taken
	// to be announced, the HTLC would be held, and the offer refused for another reason.
	use crate::routing::router::{Path, RouteHop};
	use crate::types::features::{ChannelFeatures, NodeFeatures};
	use crate::util::config::HTLCInterceptionFlags;
	let chanmon_cfgs = create_chanmon_cfgs(4);
	let node_cfgs = create_node_cfgs(4, &chanmon_cfgs);
	let mut provider_config = test_default_channel_config();
	provider_config.accept_forwards_to_priv_channels = true;
	let mut wallet_config = test_default_channel_config();
	wallet_config.htlc_interception_flags = HTLCInterceptionFlags::FromPublicToPublicChannels as u8;
	let configs = [None, Some(provider_config), Some(wallet_config), None];
	let node_chanmgrs = create_node_chanmgrs(4, &node_cfgs, &configs);
	let nodes = create_network(4, &node_cfgs, &node_chanmgrs);
	const BEYOND: usize = 3;
	create_announced_chan_between_nodes(&nodes, PAYER, PROVIDER);
	create_unannounced_chan_between_nodes_with_value(&nodes, PROVIDER, WALLET, 100000, 10001);
	create_announced_chan_between_nodes(&nodes, WALLET, BEYOND);
	let scid_to = |from: usize, to: usize| {
		let channels = nodes[from].node.list_channels();
		let channel =
			channels.iter().find(|channel| channel.counterparty.node_id == id(&nodes, to));
		channel.unwrap().short_channel_id.unwrap()
	};
	let hop = |from: usize, to: usize, fee_msat: u64, cltv_expiry_delta: u32| RouteHop {
		pubkey: id(&nodes, to),
		node_features: NodeFeatures::empty(),
		short_channel_id: scid_to(from, to),
		channel_features: ChannelFeatures::empty(),
		fee_msat,
		cltv_expiry_delta,
		maybe_announced_channel: true,
	};
	let route = Route {
		paths: vec![Path {
			hops: vec![
				hop(PAYER, PROVIDER, 1000, 72),
				hop(PROVIDER, WALLET, 1000, 72),
				hop(WALLET, BEYOND, AMOUNT_MSAT, TEST_FINAL_CLTV),
			],
			blinded_tail: None,
		}],
		route_params: None,
	};
	let (_, payment_hash, payment_secret) =
		get_payment_preimage_hash(&nodes[BEYOND], Some(AMOUNT_MSAT), None);
	send(&nodes, &route, payment_hash, secret_only(payment_secret), None);
	let offer = forward(&nodes);
	nodes[WALLET].node.peer_disconnected(id(&nodes, BEYOND));
	nodes[BEYOND].node.peer_disconnected(id(&nodes, WALLET));
	assert_refused_as_the_htlc(&nodes, &offer, LocalHTLCFailureReason::PeerOffline);
}

#[test]
fn offered_htlcs_of_two_payments_are_each_checked_against_their_own() {
	// Offers of two payment hashes are passed together. The wallet holds a half of the
	// first payment; the second has offers only. Each offer is checked against the parts
	// held and the offers of its own payment, in any interleaving, and the bound on the
	// amounts is per payment.
	network!(nodes, chanmon_cfgs);
	create_announced_chan_between_nodes(&nodes, PAYER, WALLET);
	let wallet = &nodes[WALLET];
	let total_msat = 2 * AMOUNT_MSAT;
	// The first payment: a half held, an offer of the other half, and one after the total.
	let (_, hash_one, secret_one) = invoice(&nodes);
	let fields_one = RecipientOnionFields::secret_only(secret_one, total_msat);
	let (held_offer, _) = send_direct_from(&nodes, PAYER, hash_one, fields_one.clone(), None, None);
	add_direct(&nodes, &held_offer);
	assert!(wallet.node.get_and_clear_pending_events().is_empty());
	let height = wallet_height(&nodes) + 1;
	let one_add = offer_only(&nodes, hash_one, &fields_one, AMOUNT_MSAT, &session_key(21), height);
	let one = check_offer_from(&nodes, PAYER, &one_add, &[]).unwrap();
	let one_after_add =
		offer_only(&nodes, hash_one, &fields_one, AMOUNT_MSAT, &session_key(22), height);
	let one_after = check_offer_from(&nodes, PAYER, &one_after_add, &[]).unwrap();
	// The second payment: halves offered, the first with nearly all the bitcoin there is
	// as its amount.
	let (_, hash_two, secret_two) = invoice(&nodes);
	let fields_two = RecipientOnionFields::secret_only(secret_two, total_msat);
	let offer_two = |amount_msat, key| {
		let mut add =
			offer_only(&nodes, hash_two, &fields_two, AMOUNT_MSAT, &session_key(key), height);
		add.amount_msat = amount_msat;
		let alone = check_offer_from(&nodes, PAYER, &add, &[]).unwrap();
		(add, alone)
	};
	let (_, two_a) = offer_two(msgs::MAX_VALUE_MSAT - AMOUNT_MSAT - 1, 23);
	let (_, two_b) = offer_two(AMOUNT_MSAT, 24);
	let (_, two_c) = offer_two(AMOUNT_MSAT + 1, 25);

	// The bound is per payment: the first payment's offer passes beside the large one.
	assert_eq!(check_offer_from(&nodes, PAYER, &one_add, &[&two_a]), Ok(one.clone()));
	assert_eq!(recheck(&nodes, &[&two_a, &one]), Vec::new());
	assert_eq!(recheck(&nodes, &[&one, &two_a]), Vec::new());
	// The half held is counted for the first payment wherever its offers come among those
	// passed, also after two offers of the second.
	let one_refused = wallet.node.offered_htlc_payment_details_failure(&one_after);
	let checked = check_offer_from(&nodes, PAYER, &one_after_add, &[&two_a, &one]);
	assert_eq!(checked, Err(one_refused.clone()));
	assert_eq!(recheck(&nodes, &[&two_b, &one, &one_after]), vec![(2, one_refused.clone())]);
	assert_eq!(recheck(&nodes, &[&two_a, &two_b, &one, &one_after]), vec![(3, one_refused)]);
	// The second payment: its other half is within the bound after the large one by one
	// msat, and one msat more is over it.
	assert_eq!(recheck(&nodes, &[&one, &two_a, &two_b]), Vec::new());
	let two_c_refused = wallet.node.offered_htlc_payment_details_failure(&two_c);
	assert_eq!(recheck(&nodes, &[&one, &two_a, &two_c]), vec![(2, two_c_refused)]);
}
