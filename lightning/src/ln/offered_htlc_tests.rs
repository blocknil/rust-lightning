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
	let wallet = &nodes[WALLET];
	wallet.node.get_and_clear_needs_persistence();
	let state = wallet.node.encode();
	let held = wallet.node.received_amount_msat(add.payment_hash);

	let result = wallet.node.check_offered_htlc(
		&id(nodes, PROVIDER),
		add.amount_msat,
		add.payment_hash,
		add.cltv_expiry,
		add.onion_routing_packet.clone(),
		add.blinding_point,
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
	// provider is to forward, is not one the provider accepts as offered.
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
/// gives the HTLC itself for that reason.
fn do_failure_of_an_accepted_offer(mpp_timeout: bool) {
	network!(nodes, chanmon_cfgs);
	let wallet = &nodes[WALLET];
	let total_msat = if mpp_timeout { 2 * AMOUNT_MSAT } else { AMOUNT_MSAT };
	let (_, payment_hash, payment_secret) =
		get_payment_preimage_hash(wallet, Some(total_msat), None);
	let route = route_to_wallet(&nodes, AMOUNT_MSAT);
	let fields = RecipientOnionFields::secret_only(payment_secret, total_msat);
	send(&nodes, &route, payment_hash, fields, None);
	let offer = forward(&nodes);
	let offered = check_offer(&nodes, &offer.add).unwrap();
	assert_eq!(offered.total_msat, total_msat);

	let (reason, data) = if mpp_timeout {
		(LocalHTLCFailureReason::MPPTimeout, Vec::new())
	} else {
		(
			LocalHTLCFailureReason::IncorrectPaymentDetails,
			payment_details_data(AMOUNT_MSAT, wallet_height(&nodes)),
		)
	};
	let made = offered.failure(reason, data.clone());

	add(&nodes, &offer);
	if mpp_timeout {
		// The other part never comes.
		assert!(wallet.node.get_and_clear_pending_events().is_empty());
		for _ in 0..MPP_TIMEOUT_TICKS {
			wallet.node.timer_tick_occurred();
		}
	} else {
		expect_payment_claimable!(wallet, payment_hash, payment_secret, AMOUNT_MSAT);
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
	let made = offered.failure(LocalHTLCFailureReason::TemporaryNodeFailure, Vec::new());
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
