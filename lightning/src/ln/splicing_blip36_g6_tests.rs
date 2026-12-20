// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Blocknil patch (bLIP-36 G6): a purchase of liquidity never becomes the channel's funding,
//! and the two cases where its fee is paid. Tests only: the record of a purchase sits on its
//! round and then on its candidate (G1, G2), and the fee of types 0 and 130 only in the new
//! funding's scope (G4a), so all of it goes with them.
//!
//! A signed purchase that does not become the funding leaves each side the balance it had
//! before the purchase, on chain as well: liquidity ads and bLIP-36 leave an unfinished funding
//! unpaid (bLIP-36 lines 196-200 for the seller's side). No divergence.
//!
//! - Case 1: the round is dropped before the `tx_signatures` exchange (an abort from either
//!   side, a cancel, a reconnection that does not resume it).
//! - Case 2: a commitment transaction of the old funding confirms (a force close before the
//!   lock), the buyer's and the seller's; also at the step before, with both
//!   `commitment_signed` exchanged and the `tx_signatures` not.
//! - Case 3: the splice transaction confirms and the channel is then force-closed: the new
//!   funding's commitment transaction pays the seller the fee.
//! - Case 4: a cooperative close while the purchase is signed and not locked waits for the lock
//!   and then spends the new funding, with the fee paid.
//! - What the monitors report before the lock (`get_claimable_balances`).
//!
//! Each is run again with both nodes restarted between the signing and the event.
//!
//! What the outcome checks do not see: a record copied onto the candidate at the exchange of
//! `tx_signatures` and left on the round as well (instead of moved) is caught only by the
//! check that the round holds none once the signatures are exchanged
//! (`assert_candidate_carries_the_purchase`). In outcome terms it is equivalent: the round's
//! copy goes with the pending splice at the lock, or with the channel.
//!
//! Design: infra `docs/notes/blip36-stage-g-design.md` §10 G6 (and §6, §7's "Uncertain").

use super::*;

use crate::chain::channelmonitor::Balance;
use crate::sign::SpendableOutputDescriptor;

/// The 1,000,000 msat the wallet pays the provider after the purchase is signed, on both
/// fundings' commitments, in the tests of a close: a commitment transaction of the old funding
/// signed after the purchase still carries no fee.
const PAID_AFTER_SIGNING_SAT: u64 = 1_000;

/// What each side had before the purchase: its balance in msat and what its monitor said it
/// could claim on chain, in sats, on the channel's funding then, `funding_txid`.
#[derive(Clone, Copy, Debug)]
struct Before {
	funding_txid: Txid,
	provider_msat: u64,
	wallet_msat: u64,
	provider_claimable: u64,
	wallet_claimable: u64,
}

fn before<'a, 'b, 'c>(nodes: &Vec<Node<'a, 'b, 'c>>, channel_id: ChannelId) -> Before {
	let (provider, wallet) = (&nodes[0], &nodes[1]);
	// Nothing is pending: the monitors know one funding only.
	for node in [provider, wallet] {
		match &node.chain_monitor.chain_monitor.get_claimable_balances(&[])[..] {
			[Balance::ClaimableOnChannelClose { balance_candidates, .. }] => {
				assert_eq!(balance_candidates.len(), 1)
			},
			balances => panic!("Unexpected balances {balances:?}"),
		}
	}
	let before = Before {
		funding_txid: blip36_funding_txid(provider),
		provider_msat: blip36_balance_msat(provider, wallet, channel_id),
		wallet_msat: blip36_balance_msat(wallet, provider, channel_id),
		provider_claimable: blip36_claimable_sats(provider),
		wallet_claimable: blip36_claimable_sats(wallet),
	};
	// The provider opened the channel: it pays the commitment's fee and anchors; the wallet's
	// balance is all it can claim.
	assert_eq!(before.wallet_msat, 40_000_000);
	assert_eq!(before.wallet_claimable, 40_000);
	assert!(before.provider_claimable < before.provider_msat / 1000);
	before
}

/// What a purchase moves, from its handshake: what the provider adds, the wallet's share of the
/// splice's mining fee, and the liquidity fee that moves inside the splice (none for 128).
#[derive(Clone, Copy, Debug)]
struct Moves {
	added: u64,
	share: u64,
	fee: u64,
}

fn moves(handshake: &Blip36Handshake, payment_type: u8) -> Moves {
	Moves {
		added: u64::try_from(handshake.splice_ack.funding_contribution_satoshis).unwrap(),
		share: handshake.wallet_contribution.estimated_fee().to_sat(),
		fee: blip36_g5_fee_moved_sat(payment_type),
	}
}

/// Each side's balance in msat in the new funding.
fn new_balances_msat(before: &Before, moves: &Moves) -> (u64, u64) {
	(
		before.provider_msat + (moves.added + moves.fee) * 1000,
		before.wallet_msat - (moves.share + moves.fee) * 1000,
	)
}

/// What each side could claim on chain on the new funding, in sats: the provider's commitment
/// fee and anchors are the same on both fundings.
fn new_claimable(before: &Before, moves: &Moves) -> (u64, u64) {
	(
		before.provider_claimable + moves.added + moves.fee,
		before.wallet_claimable - moves.share - moves.fee,
	)
}

/// Both sides hold the purchase's record on its round, and the round's funding moves the fee.
fn assert_round_carries_the_purchase<'a, 'b, 'c>(
	nodes: &Vec<Node<'a, 'b, 'c>>, channel_id: ChannelId, payment_type: u8, before: &Before,
	moves: &Moves,
) {
	let (provider, wallet) = (&nodes[0], &nodes[1]);
	let seller = blip36_purchase_record(provider, wallet, channel_id).unwrap();
	let buyer = blip36_purchase_record(wallet, provider, channel_id).unwrap();
	assert!(!seller.is_buyer() && buyer.is_buyer());
	assert_eq!(seller.request().payment_details.payment_type(), payment_type as u64);
	assert_eq!(seller.fee_shift_msat(), moves.fee as i64 * 1000);
	assert_eq!(buyer.fee_shift_msat(), -(moves.fee as i64) * 1000);
	let (provider_new, wallet_new) = new_balances_msat(before, moves);
	assert_eq!(
		blip36_g4a_pending_balances(provider, wallet, channel_id),
		(Some(provider_new), vec![])
	);
	assert_eq!(
		blip36_g4a_pending_balances(wallet, provider, channel_id),
		(Some(wallet_new), vec![])
	);
	// The channel's own balances have not moved.
	assert_eq!(blip36_balance_msat(provider, wallet, channel_id), before.provider_msat);
	assert_eq!(blip36_balance_msat(wallet, provider, channel_id), before.wallet_msat);
}

/// The signatures were exchanged: each side's record is on its candidate and no longer on a
/// round, and the candidate's funding moves the fee.
fn assert_candidate_carries_the_purchase<'a, 'b, 'c>(
	nodes: &Vec<Node<'a, 'b, 'c>>, channel_id: ChannelId, payment_type: u8, before: &Before,
	moves: &Moves,
) {
	let (provider, wallet) = (&nodes[0], &nodes[1]);
	let (provider_new, wallet_new) = new_balances_msat(before, moves);
	for (node, peer, is_buyer, new_msat, msat) in [
		(provider, wallet, false, provider_new, before.provider_msat),
		(wallet, provider, true, wallet_new, before.wallet_msat),
	] {
		assert_eq!(blip36_purchase_record(node, peer, channel_id), None);
		let records = blip36_candidate_records(node, peer, channel_id);
		assert_eq!(records.len(), 1);
		let record = records[0].clone().unwrap();
		assert_eq!(record.is_buyer(), is_buyer);
		assert_eq!(record.request().payment_details.payment_type(), payment_type as u64);
		let shift = if is_buyer { -(moves.fee as i64) } else { moves.fee as i64 } * 1000;
		assert_eq!(record.fee_shift_msat(), shift);
		assert_eq!(blip36_g4a_pending_balances(node, peer, channel_id), (None, vec![new_msat]));
		assert_eq!(blip36_balance_msat(node, peer, channel_id), msat);
	}
}

/// Neither side has anything of the purchase left: no round, no candidate, no record, no
/// request; each side's balance and what its monitor says it can claim are as before it.
fn assert_purchase_gone<'a, 'b, 'c>(
	nodes: &Vec<Node<'a, 'b, 'c>>, channel_id: ChannelId, funding_txid: Txid, before: &Before,
) {
	let (provider, wallet) = (&nodes[0], &nodes[1]);
	for (node, peer, msat, claimable) in [
		(provider, wallet, before.provider_msat, before.provider_claimable),
		(wallet, provider, before.wallet_msat, before.wallet_claimable),
	] {
		blip36_assert_purchase_round_gone(
			node,
			peer,
			channel_id,
			funding_txid,
			before.funding_txid,
			msat,
		);
		assert_eq!(blip36_purchase_record(node, peer, channel_id), None);
		assert!(blip36_candidate_records(node, peer, channel_id).is_empty());
		assert_eq!(blip36_g4a_pending_balances(node, peer, channel_id), (None, vec![]));
		assert_eq!(blip36_claimable_sats(node), claimable);
	}
	assert_eq!(blip36_pending_request_id(provider, wallet, &channel_id), None);
}

/// A new purchase of the same type on the channel starts, is signed and locks, moving the fee
/// once: from the balances of `before`, the provider has what it added and the fee, the wallet
/// has paid its share and the fee. Payments flow.
fn assert_next_purchase_locks<'a, 'b, 'c>(
	nodes: &Vec<Node<'a, 'b, 'c>>, channel_id: ChannelId, payment_type: u8, before: &Before,
) {
	let handshake = blip36_g5_purchase_awaiting_signatures(nodes, channel_id, payment_type);
	let moves = moves(&handshake, payment_type);
	let (provider, wallet) = (&nodes[0], &nodes[1]);
	let signed = blip36_sign_splice_transaction(provider, wallet, &handshake);
	mine_transaction(provider, &signed.splice_tx);
	mine_transaction(wallet, &signed.splice_tx);
	let locked = lock_splice_after_blocks(provider, wallet, ANTI_REORG_DELAY - 1);
	assert!(locked.stfu.is_none());
	assert_eq!(blip36_funding_txid(provider), signed.splice_tx.compute_txid());
	let (provider_new, wallet_new) = new_balances_msat(before, &moves);
	assert_eq!(blip36_balance_msat(provider, wallet, channel_id), provider_new);
	assert_eq!(blip36_balance_msat(wallet, provider, channel_id), wallet_new);
	blip36_assert_payments_flow(provider, wallet);
}

/// The values a transaction pays, sorted, anchors left out.
fn pays(tx: &Transaction) -> Vec<u64> {
	let mut pays = tx
		.output
		.iter()
		.map(|output| output.value.to_sat())
		.filter(|sats| *sats != crate::ln::channel::ANCHOR_OUTPUT_VALUE_SATOSHI)
		.collect::<Vec<_>>();
	pays.sort();
	pays
}

/// What the node's monitor reports from here to the end of a close: the values of its
/// `SpendableOutputs`, one output each, and the coins and change scripts of each
/// `DiscardFunding`. A request to bump a commitment transaction's fee (made again at blocks in
/// some connect styles) is left out.
fn close_reports<'a, 'b, 'c>(
	node: &Node<'a, 'b, 'c>, channel_id: &ChannelId,
) -> (Vec<u64>, Vec<(Vec<bitcoin::OutPoint>, Vec<ScriptBuf>)>) {
	let mut spendable = Vec::new();
	let mut discarded = Vec::new();
	for event in node.chain_monitor.chain_monitor.get_and_clear_pending_events() {
		match event {
			Event::SpendableOutputs { outputs, channel_id: spendable_for, .. } => {
				assert_eq!(spendable_for, Some(*channel_id));
				assert_eq!(outputs.len(), 1);
				let value = match &outputs[0] {
					SpendableOutputDescriptor::StaticPaymentOutput(descriptor) => {
						descriptor.output.value
					},
					SpendableOutputDescriptor::DelayedPaymentOutput(descriptor) => {
						descriptor.output.value
					},
					descriptor => panic!("Unexpected descriptor {descriptor:?}"),
				};
				spendable.push(value.to_sat());
			},
			Event::BumpTransaction(BumpTransactionEvent::ChannelClose { .. }) => {},
			Event::DiscardFunding {
				channel_id: discarded_for,
				funding_info: FundingInfo::Contribution { inputs, outputs },
			} => {
				assert_eq!(discarded_for, *channel_id);
				discarded.push((inputs, outputs));
			},
			event => panic!("Unexpected event {event:?}"),
		}
	}
	(spendable, discarded)
}

/// The provider's coin in the purchase and its change script, as its monitor names them when
/// it releases them: the old funding was spent for good by a transaction that is not the
/// splice, so the splice can never confirm.
fn provider_coin_released(
	handshake: &Blip36Handshake,
) -> Vec<(Vec<bitcoin::OutPoint>, Vec<ScriptBuf>)> {
	let contribution = handshake.provider_contribution.clone().unwrap();
	let (coins, change) = contribution.into_contributed_inputs_and_outputs();
	assert_eq!(coins.len(), 1);
	assert_eq!(change.len(), 1);
	vec![(coins, change)]
}

/// Both nodes restart from what they would write now (into `$restarted`, declared before the
/// nodes so that it outlives them), and reconnect. While the round is still being signed and
/// the provider has signed (`$provider_signed`), its `commitment_signed`, which the wallet had
/// only set aside, comes again.
macro_rules! restart_both_and_reconnect {
	($nodes: ident, $channel_id: ident, $payment_type: expr, $provider_signed: expr,
	 ($pp: ident, $pcm: ident, $pr: ident, $wp: ident, $wcm: ident, $wr: ident)) => {
		blip36_g2_restart_both!(
			$nodes,
			$channel_id,
			$pp,
			$pcm,
			$pr,
			$wp,
			$wcm,
			$wr,
			blip36_g5_rates($payment_type)
		);
		let mut reconnect_args = ReconnectArgs::new(&$nodes[0], &$nodes[1]);
		reconnect_args.send_announcement_sigs = (true, true);
		reconnect_args.send_interactive_tx_commit_sig = (false, $provider_signed);
		reconnect_nodes(reconnect_args);
	};
}

// Case 1: the round is dropped before the `tx_signatures` exchange.

/// What drops the round, at the step where the two sides are asked to sign it.
#[derive(Clone, Copy, Debug, PartialEq)]
enum DropCause {
	/// The provider has signed and sent its `commitment_signed`; the wallet calls the round off
	/// instead of signing (`cancel_funding_contributed`, the user's API): its `tx_abort`, which
	/// the provider echoes.
	WalletCancels,
	/// Neither has signed; the provider calls the round off instead of signing: its `tx_abort`,
	/// which the wallet echoes.
	ProviderCancels,
	/// The provider has signed; the wallet restarts from what it wrote before the purchase
	/// began, so at the reconnection its `channel_reestablish` names no round: it answers the
	/// provider's with `tx_abort` and the provider drops its round (F9a's "a reconnection that
	/// does not resume the round").
	NotResumed,
}

#[test]
fn blip36_g6_purchase_dropped_before_the_tx_signatures_exchange() {
	// Case 1, type 130 (type 128 moves no balance, and its drop is G1's tests'). The round is
	// dropped from each cause while it is being signed: by a `tx_abort` from either side (the
	// wallet's cancel, the provider's cancel) and by a reconnection that does not resume it.
	// Both sides' records went with it, neither shows a round being signed, and each side's
	// balance, and what its monitor says it can claim on chain, is as before the purchase. A
	// new purchase then starts and locks, moving the fee once. Again with both nodes restarted
	// at the signing step, before the round is dropped.
	for drop in [DropCause::WalletCancels, DropCause::ProviderCancels, DropCause::NotResumed] {
		for reload in [false, true] {
			do_blip36_g6_purchase_dropped(130, drop, reload);
		}
	}
}

fn do_blip36_g6_purchase_dropped(payment_type: u8, drop: DropCause, reload: bool) {
	println!("payment_type {payment_type}, drop {drop:?}, reload {reload}");
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	// The second set is for the restart from what the wallet wrote before the purchase.
	let (provider_persister, wallet_persister);
	let (provider_persister_2, wallet_persister_2);
	let (provider_chain_monitor, wallet_chain_monitor);
	let (provider_chain_monitor_2, wallet_chain_monitor_2);
	let (provider_reload, wallet_reload);
	let (provider_reload_2, wallet_reload_2);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let channel_id = blip36_g5_network(&nodes, payment_type);
	let provider_id = nodes[0].node.get_our_node_id();
	let wallet_id = nodes[1].node.get_our_node_id();
	let before = before(&nodes, channel_id);
	// What the wallet wrote before the purchase began, which it restarts from when the
	// reconnection does not resume the round.
	let wallet_ser_before = nodes[1].node.encode();
	let wallet_monitor_before = get_monitor!(nodes[1], channel_id).encode();

	let request = blip36_g4a_request(payment_type, 50_000, blip36_funding_rate(), 1);
	let handshake = blip36_purchase_answered_for(
		&nodes[0],
		&nodes[1],
		channel_id,
		Blip36Buyer::FeeOnly,
		request,
		50_000,
		Amount::from_sat(50_000),
	);
	let moves = moves(&handshake, payment_type);
	let provider_signs = drop != DropCause::ProviderCancels;
	if provider_signs {
		blip36_build_splice_transaction(&nodes[0], &nodes[1], channel_id, &handshake);
	} else {
		// The transaction is built, and neither side has signed.
		nodes[1].node.handle_splice_ack(provider_id, &handshake.splice_ack);
		complete_interactive_funding_negotiation_for_both(
			&nodes[1],
			&nodes[0],
			channel_id,
			handshake.wallet_contribution.clone(),
			handshake.provider_contribution.clone(),
			handshake.splice_ack.funding_contribution_satoshis,
			handshake.new_funding_script(),
		);
	}
	let being_signed = blip36_being_signed(&nodes[0]).unwrap();
	assert_eq!(being_signed.we_signed, provider_signs);
	let funding_txid = being_signed.txid;
	assert_round_carries_the_purchase(&nodes, channel_id, payment_type, &before, &moves);
	// Each side is asked to sign. The event comes again after a restart.
	let _wallet_signing = get_event!(nodes[1], Event::FundingTransactionReadyForSigning);
	if !provider_signs {
		let _provider_signing = get_event!(nodes[0], Event::FundingTransactionReadyForSigning);
	}

	if reload && drop != DropCause::NotResumed {
		restart_both_and_reconnect!(
			nodes,
			channel_id,
			payment_type,
			provider_signs,
			(
				provider_persister,
				provider_chain_monitor,
				provider_reload,
				wallet_persister,
				wallet_chain_monitor,
				wallet_reload
			)
		);
		assert_round_carries_the_purchase(&nodes, channel_id, payment_type, &before, &moves);
		let _wallet_signing = get_event!(nodes[1], Event::FundingTransactionReadyForSigning);
		if !provider_signs {
			let _provider_signing = get_event!(nodes[0], Event::FundingTransactionReadyForSigning);
		}
	}

	match drop {
		DropCause::WalletCancels => {
			let (provider, wallet) = (&nodes[0], &nodes[1]);
			wallet.node.cancel_funding_contributed(&channel_id, &provider_id).unwrap();
			let reason = NegotiationFailureReason::LocallyCanceled;
			let contribution = &handshake.wallet_contribution;
			blip36_expect_fee_only_failed(wallet, &channel_id, contribution, reason);
			let tx_abort = get_event_msg!(wallet, MessageSendEvent::SendTxAbort, provider_id);
			blip36_provider_echoes_tx_abort(provider, wallet, &tx_abort, true);
		},
		DropCause::ProviderCancels => {
			let (provider, wallet) = (&nodes[0], &nodes[1]);
			provider.node.cancel_funding_contributed(&channel_id, &wallet_id).unwrap();
			blip36_expect_round_with_coin_failed(
				provider,
				NegotiationFailureReason::LocallyCanceled,
			);
			let tx_abort = get_event_msg!(provider, MessageSendEvent::SendTxAbort, wallet_id);
			wallet.node.handle_tx_abort(provider_id, &tx_abort);
			let reason = NegotiationFailureReason::CounterpartyAborted {
				msg: UntrustedString(tx_abort_data(&tx_abort)),
			};
			let contribution = &handshake.wallet_contribution;
			blip36_expect_fee_only_failed(wallet, &channel_id, contribution, reason);
			let echo = get_event_msg!(wallet, MessageSendEvent::SendTxAbort, provider_id);
			provider.node.handle_tx_abort(wallet_id, &echo);
			assert!(provider.node.get_and_clear_pending_msg_events().is_empty());
			assert!(provider.node.get_and_clear_pending_events().is_empty());
			check_added_monitors(provider, 0);
			check_added_monitors(wallet, 0);
		},
		DropCause::NotResumed => {
			nodes[0].node.peer_disconnected(wallet_id);
			nodes[1].node.peer_disconnected(provider_id);
			if reload {
				let provider_ser = nodes[0].node.encode();
				let provider_monitor = get_monitor!(nodes[0], channel_id).encode();
				reload_node!(
					nodes[0],
					&provider_ser,
					&[&provider_monitor],
					provider_persister_2,
					provider_chain_monitor_2,
					provider_reload_2
				);
				nodes[0].node.set_will_fund_rates(Some(blip36_g5_rates(payment_type)));
			}
			reload_node!(
				nodes[1],
				&wallet_ser_before,
				&[&wallet_monitor_before],
				wallet_persister_2,
				wallet_chain_monitor_2,
				wallet_reload_2
			);
			let (provider, wallet) = (&nodes[0], &nodes[1]);
			assert_eq!(blip36_being_signed(wallet), None);
			// The wallet's `tx_abort` reaches the provider, which echoes it. The wallet
			// remembers no commitment update, so it sends `channel_ready` again.
			let mut reconnect_args = ReconnectArgs::new(provider, wallet);
			reconnect_args.send_channel_ready = (true, false);
			reconnect_args.send_announcement_sigs = (true, true);
			reconnect_args.send_tx_abort = (true, false);
			reconnect_nodes(reconnect_args);
			let reason = NegotiationFailureReason::CounterpartyAborted {
				msg: UntrustedString(
					"Signing was not completed for this funding transaction; it may be forgotten."
						.to_owned(),
				),
			};
			blip36_expect_round_with_coin_failed(provider, reason);
			assert!(wallet.node.get_and_clear_pending_events().is_empty());
		},
	}

	assert_purchase_gone(&nodes, channel_id, funding_txid, &before);
	assert_next_purchase_locks(&nodes, channel_id, payment_type, &before);
}

// Cases 2 and 3: a force close of a signed purchase, before the splice transaction confirms
// and after.

/// Which side force-closes the channel, and so whose commitment transaction confirms.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Closer {
	Wallet,
	Provider,
}

#[test]
fn blip36_g6_old_funding_commitment_confirms_without_the_fee() {
	// Case 2, type 130 (with type 128 nothing moves either way). The purchase is signed and
	// not locked, and the wallet pays the provider 1,000 sats over both fundings. Then the
	// channel is force-closed before the splice transaction confirms, by the wallet and by the
	// provider: the closer's commitment transaction spends the old funding, and it, the
	// outputs it pays and what each side's monitor then has to claim are the balances before
	// the purchase, moved by the payment only. No fee. Again with both nodes restarted after
	// the signatures.
	for closer in [Closer::Wallet, Closer::Provider] {
		for reload in [false, true] {
			do_blip36_g6_force_close(130, false, closer, reload);
		}
	}
}

#[test]
fn blip36_g6_splice_confirms_then_force_close_pays_the_fee() {
	// Case 3. As case 2, but the splice transaction confirms (one block, not locked) before
	// the force close: the closer's commitment transaction spends the new funding, and pays
	// the provider what it added and the fee, the wallet its balance less its share of the
	// mining fee and the fee. With type 128, for which the outcome differs, nothing else
	// moves.
	for payment_type in [130, 128] {
		for closer in [Closer::Wallet, Closer::Provider] {
			for reload in [false, true] {
				do_blip36_g6_force_close(payment_type, true, closer, reload);
			}
		}
	}
}

fn do_blip36_g6_force_close(payment_type: u8, splice_confirms: bool, closer: Closer, reload: bool) {
	println!(
		"payment_type {payment_type}, splice_confirms {splice_confirms}, closer {closer:?}, reload {reload}"
	);
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let (provider_persister, wallet_persister);
	let (provider_chain_monitor, wallet_chain_monitor);
	let (provider_reload, wallet_reload);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let channel_id = blip36_g5_network(&nodes, payment_type);
	let before = before(&nodes, channel_id);

	let handshake = blip36_g5_purchase_awaiting_signatures(&nodes, channel_id, payment_type);
	let moves = moves(&handshake, payment_type);
	let signed = blip36_sign_splice_transaction(&nodes[0], &nodes[1], &handshake);
	assert!(signed.provider_splice_locked.is_none() && signed.wallet_splice_locked.is_none());
	let funding_txid = signed.splice_tx.compute_txid();
	assert_candidate_carries_the_purchase(&nodes, channel_id, payment_type, &before, &moves);
	if reload {
		restart_both_and_reconnect!(
			nodes,
			channel_id,
			payment_type,
			false,
			(
				provider_persister,
				provider_chain_monitor,
				provider_reload,
				wallet_persister,
				wallet_chain_monitor,
				wallet_reload
			)
		);
		assert_candidate_carries_the_purchase(&nodes, channel_id, payment_type, &before, &moves);
	}
	let (provider, wallet) = (&nodes[0], &nodes[1]);
	let provider_id = provider.node.get_our_node_id();
	let wallet_id = wallet.node.get_our_node_id();

	// The wallet pays the provider, on both fundings' commitments.
	send_payment(wallet, &[provider], PAID_AFTER_SIGNING_SAT * 1000);
	let paid = PAID_AFTER_SIGNING_SAT;
	if splice_confirms {
		mine_transaction(provider, &signed.splice_tx);
		mine_transaction(wallet, &signed.splice_tx);
	}

	let (closer_node, peer_node, peer_id) = match closer {
		Closer::Wallet => (wallet, provider, provider_id),
		Closer::Provider => (provider, wallet, wallet_id),
	};
	let message = "G6".to_owned();
	closer_node
		.node
		.force_close_broadcasting_latest_txn(&channel_id, &peer_id, message.clone())
		.unwrap();
	let reason = ClosureReason::HolderForceClosed { broadcasted_latest_txn: Some(true), message };
	check_closed_event(closer_node, 1, reason, &[peer_id], 100_000);
	check_closed_broadcast(closer_node, 1, true);
	check_added_monitors(closer_node, 1);
	// On the anchor channels of these tests the commitment transaction waits for its fee to be
	// bumped: it is the one the closer's monitor asks to bump.
	let mut bumped = blip36_monitor_asks_for_a_bump(closer_node, &channel_id);
	assert_eq!(bumped.len(), 1);
	let commitment_tx = bumped.remove(0);
	assert_eq!(commitment_tx.input.len(), 1);
	let spent = commitment_tx.input[0].previous_output.txid;

	// What the commitment transaction pays, and each side can claim, in sats.
	let (provider_sats, wallet_sats) = if splice_confirms {
		assert_eq!(spent, funding_txid);
		let (provider_new, wallet_new) = new_claimable(&before, &moves);
		(provider_new + paid, wallet_new - paid)
	} else {
		assert_eq!(spent, before.funding_txid);
		(before.provider_claimable + paid, before.wallet_claimable - paid)
	};
	assert_eq!(pays(&commitment_tx), vec![wallet_sats, provider_sats]);

	mine_transaction(provider, &commitment_tx);
	mine_transaction(wallet, &commitment_tx);
	let closer_id = closer_node.node.get_our_node_id();
	check_closed_event(peer_node, 1, ClosureReason::CommitmentTxConfirmed, &[closer_id], 100_000);
	check_closed_broadcast(peer_node, 1, true);
	check_added_monitors(peer_node, 1);
	assert_eq!(blip36_claimable_sats(provider), provider_sats);
	assert_eq!(blip36_claimable_sats(wallet), wallet_sats);

	// The close matures: each side's monitor reports its output as spendable, once. On the old
	// funding, the provider's monitor also releases the coin it put in the splice, once; the
	// wallet added none. Once the splice confirmed, that coin is spent, and nothing is released.
	let mut reports = Vec::new();
	connect_blocks(provider, BREAKDOWN_TIMEOUT as u32);
	connect_blocks(wallet, BREAKDOWN_TIMEOUT as u32);
	for node in [provider, wallet] {
		reports.push(close_reports(node, &channel_id));
		assert!(node.node.get_and_clear_pending_events().is_empty());
	}
	let released = if splice_confirms { vec![] } else { provider_coin_released(&handshake) };
	assert_eq!(reports, [(vec![provider_sats], released), (vec![wallet_sats], vec![])]);
	for node in [provider, wallet] {
		assert_eq!(blip36_claimable_sats(node), 0);
		// The funding the commitment transaction did not spend is no longer watched for.
		let unspent = if splice_confirms { before.funding_txid } else { funding_txid };
		node.chain_source.remove_watched_by_txid(unspent);
	}
}

/// The kinds of the node's pending events, in order, each a name; they are cleared.
fn event_kinds<'a, 'b, 'c>(node: &Node<'a, 'b, 'c>) -> Vec<&'static str> {
	let events = node.node.get_and_clear_pending_events();
	events
		.iter()
		.map(|event| match event {
			Event::ChannelClosed { .. } => "ChannelClosed",
			Event::SpliceNegotiated { .. } => "SpliceNegotiated",
			Event::SpliceNegotiationFailed { reason, .. } => {
				assert_eq!(*reason, NegotiationFailureReason::ChannelClosing);
				"SpliceNegotiationFailed"
			},
			Event::DiscardFunding { .. } => "DiscardFunding",
			event => panic!("Unexpected event {event:?}"),
		})
		.collect()
}

#[test]
fn blip36_g6_old_funding_commitment_confirms_while_tx_signatures_are_exchanged() {
	// Case 2 at the step before: both `commitment_signed` were exchanged, so both monitors
	// hold the new funding's commitment transactions, but only the provider's `tx_signatures`
	// went out, and never arrived. The channel is force-closed there, by the wallet and by the
	// provider: the splice transaction can never be complete (the wallet never released its
	// signatures), and the commitment transaction that confirms spends the old funding and pays
	// the balances before the purchase. No fee. Type 130; again with both nodes restarted
	// before the close (they do not reconnect, which would complete the exchange).
	for closer in [Closer::Wallet, Closer::Provider] {
		for reload in [false, true] {
			do_blip36_g6_force_close_while_being_signed(closer, reload);
		}
	}
}

fn do_blip36_g6_force_close_while_being_signed(closer: Closer, reload: bool) {
	println!("closer {closer:?}, reload {reload}");
	let payment_type = 130;
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let (provider_persister, wallet_persister);
	let (provider_chain_monitor, wallet_chain_monitor);
	let (provider_reload, wallet_reload);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let channel_id = blip36_g5_network(&nodes, payment_type);
	let provider_id = nodes[0].node.get_our_node_id();
	let wallet_id = nodes[1].node.get_our_node_id();
	let before = before(&nodes, channel_id);

	let handshake = blip36_g5_purchase_awaiting_signatures(&nodes, channel_id, payment_type);
	let moves = moves(&handshake, payment_type);
	let funding_txid = blip36_being_signed(&nodes[0]).unwrap().txid;
	{
		let (provider, wallet) = (&nodes[0], &nodes[1]);
		// The wallet signs: its `commitment_signed` goes out (the provider sends its
		// `tx_signatures` first).
		blip36_sign_funding_transaction(wallet);
		check_added_monitors(wallet, 1);
		let wallet_commit_sig = get_htlc_update_msgs(wallet, &provider_id);
		assert_eq!(expect_splice_commitments_signed_event(wallet, &provider_id).txid, funding_txid);
		provider.node.handle_commitment_signed(wallet_id, &wallet_commit_sig.commitment_signed[0]);
		check_added_monitors(provider, 1);
		assert_eq!(expect_splice_commitments_signed_event(provider, &wallet_id).txid, funding_txid);
		// The provider's `tx_signatures` is lost.
		let _ = get_event_msg!(provider, MessageSendEvent::SendTxSignatures, wallet_id);
		// Both monitors hold the new funding: its balance is the one reported.
		let (provider_new, wallet_new) = new_claimable(&before, &moves);
		assert_eq!(blip36_claimable_sats(provider), provider_new);
		assert_eq!(blip36_claimable_sats(wallet), wallet_new);
	}
	assert_round_carries_the_purchase(&nodes, channel_id, payment_type, &before, &moves);
	if reload {
		blip36_g2_restart_both!(
			nodes,
			channel_id,
			provider_persister,
			provider_chain_monitor,
			provider_reload,
			wallet_persister,
			wallet_chain_monitor,
			wallet_reload,
			blip36_g5_rates(payment_type)
		);
		assert_round_carries_the_purchase(&nodes, channel_id, payment_type, &before, &moves);
	}
	let (provider, wallet) = (&nodes[0], &nodes[1]);

	let (closer_node, peer_node, peer_id) = match closer {
		Closer::Wallet => (wallet, provider, provider_id),
		Closer::Provider => (provider, wallet, wallet_id),
	};
	let message = "G6".to_owned();
	closer_node.node.force_close_broadcasting_latest_txn(&channel_id, &peer_id, message).unwrap();
	// The provider released its `tx_signatures`, so the splice is its peer's to complete; the
	// wallet did not, and its round failed with the channel.
	let closed = if closer == Closer::Provider {
		vec!["ChannelClosed", "SpliceNegotiated"]
	} else {
		vec!["ChannelClosed", "SpliceNegotiationFailed"]
	};
	assert_eq!(event_kinds(closer_node), closed);
	// After the restart the nodes are not connected: there is no peer to send an `error` to.
	check_closed_broadcast(closer_node, 1, !reload);
	check_added_monitors(closer_node, 1);
	let mut bumped = blip36_monitor_asks_for_a_bump(closer_node, &channel_id);
	assert_eq!(bumped.len(), 1);
	let commitment_tx = bumped.remove(0);
	assert_eq!(commitment_tx.input.len(), 1);
	assert_eq!(commitment_tx.input[0].previous_output.txid, before.funding_txid);
	let (provider_sats, wallet_sats) = (before.provider_claimable, before.wallet_claimable);
	assert_eq!(pays(&commitment_tx), vec![wallet_sats, provider_sats]);

	mine_transaction(provider, &commitment_tx);
	mine_transaction(wallet, &commitment_tx);
	let closed = if closer == Closer::Provider {
		vec!["ChannelClosed", "SpliceNegotiationFailed"]
	} else {
		vec!["ChannelClosed", "SpliceNegotiated"]
	};
	assert_eq!(event_kinds(peer_node), closed);
	check_closed_broadcast(peer_node, 1, !reload);
	check_added_monitors(peer_node, 1);
	assert_eq!(blip36_claimable_sats(provider), provider_sats);
	assert_eq!(blip36_claimable_sats(wallet), wallet_sats);

	// Each side's output is spendable, once, and the provider's coin in the splice is
	// released, once.
	let mut reports = Vec::new();
	connect_blocks(provider, BREAKDOWN_TIMEOUT as u32);
	connect_blocks(wallet, BREAKDOWN_TIMEOUT as u32);
	for node in [provider, wallet] {
		reports.push(close_reports(node, &channel_id));
		assert!(node.node.get_and_clear_pending_events().is_empty());
	}
	let released = provider_coin_released(&handshake);
	assert_eq!(reports, [(vec![provider_sats], released), (vec![wallet_sats], vec![])]);
	for node in [provider, wallet] {
		assert_eq!(blip36_claimable_sats(node), 0);
		node.chain_source.remove_watched_by_txid(funding_txid);
	}
}

#[test]
fn blip36_g6_force_close_with_an_htlc_in_flight() {
	// From G6's review. Cases 2 and 3, type 130, with a 2,000 sat HTLC from the wallet to the
	// provider committed on both fundings at the force close, by either side. Its output takes
	// 43 sats more of commitment fee from the provider, who opened the channel. On the old
	// funding the commitment transaction pays the HTLC, the wallet 40,000 less it and the
	// provider its balance before the purchase: no fee. On the new funding, once the splice
	// confirmed, it pays the HTLC, the wallet 37,179 (less its share of 152 and the fee of 669)
	// and the provider 109,684 (what it added and the fee). Again with both nodes restarted
	// with the HTLC in flight.
	for splice_confirms in [false, true] {
		for closer in [Closer::Wallet, Closer::Provider] {
			for reload in [false, true] {
				do_blip36_g6_force_close_with_an_htlc_in_flight(splice_confirms, closer, reload);
			}
		}
	}
}

fn do_blip36_g6_force_close_with_an_htlc_in_flight(
	splice_confirms: bool, closer: Closer, reload: bool,
) {
	println!("splice_confirms {splice_confirms}, closer {closer:?}, reload {reload}");
	let payment_type = 130;
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let (provider_persister, wallet_persister);
	let (provider_chain_monitor, wallet_chain_monitor);
	let (provider_reload, wallet_reload);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let channel_id = blip36_g5_network(&nodes, payment_type);
	let before = before(&nodes, channel_id);
	let handshake = blip36_g5_purchase_awaiting_signatures(&nodes, channel_id, payment_type);
	let moves = moves(&handshake, payment_type);
	// The provider's acceptor fee is a sat more without `grind_signatures`.
	let added: u64 = if cfg!(feature = "grind_signatures") { 50_002 } else { 50_001 };
	assert_eq!((moves.added, moves.share, moves.fee), (added, 152, 669));
	let signed = blip36_sign_splice_transaction(&nodes[0], &nodes[1], &handshake);
	let funding_txid = signed.splice_tx.compute_txid();
	// An HTLC from the wallet, committed on both fundings.
	let _ = route_payment(&nodes[1], &[&nodes[0]], 2_000_000);
	if reload {
		blip36_g2_restart_both!(
			nodes,
			channel_id,
			provider_persister,
			provider_chain_monitor,
			provider_reload,
			wallet_persister,
			wallet_chain_monitor,
			wallet_reload,
			blip36_g5_rates(payment_type)
		);
		// With the HTLC committed, neither side sends `announcement_signatures` again.
		reconnect_nodes(ReconnectArgs::new(&nodes[0], &nodes[1]));
	}
	let (provider, wallet) = (&nodes[0], &nodes[1]);
	let provider_id = provider.node.get_our_node_id();
	let wallet_id = wallet.node.get_our_node_id();
	if splice_confirms {
		mine_transaction(provider, &signed.splice_tx);
		mine_transaction(wallet, &signed.splice_tx);
	}

	let (closer_node, peer_node, peer_id) = match closer {
		Closer::Wallet => (wallet, provider, provider_id),
		Closer::Provider => (provider, wallet, wallet_id),
	};
	let message = "G6".to_owned();
	closer_node
		.node
		.force_close_broadcasting_latest_txn(&channel_id, &peer_id, message.clone())
		.unwrap();
	let reason = ClosureReason::HolderForceClosed { broadcasted_latest_txn: Some(true), message };
	check_closed_event(closer_node, 1, reason, &[peer_id], 100_000);
	check_closed_broadcast(closer_node, 1, true);
	check_added_monitors(closer_node, 1);
	let mut bumped = blip36_monitor_asks_for_a_bump(closer_node, &channel_id);
	assert_eq!(bumped.len(), 1);
	let commitment_tx = bumped.remove(0);
	assert_eq!(commitment_tx.input.len(), 1);
	let spent = commitment_tx.input[0].previous_output.txid;
	if splice_confirms {
		assert_eq!(spent, funding_txid);
		// The provider's acceptor fee is a sat more without `grind_signatures`.
		let provider_pays: u64 = if cfg!(feature = "grind_signatures") { 109_684 } else { 109_683 };
		assert_eq!(pays(&commitment_tx), vec![2_000, 37_179, provider_pays]);
	} else {
		assert_eq!(spent, before.funding_txid);
		assert_eq!(before.provider_claimable, 59_056);
		assert_eq!(pays(&commitment_tx), vec![2_000, 38_000, 59_013]);
	}

	mine_transaction(provider, &commitment_tx);
	mine_transaction(wallet, &commitment_tx);
	let closer_id = closer_node.node.get_our_node_id();
	check_closed_event(peer_node, 1, ClosureReason::CommitmentTxConfirmed, &[closer_id], 100_000);
	check_closed_broadcast(peer_node, 1, true);
	check_added_monitors(peer_node, 1);
}

#[test]
fn blip36_g6_force_close_races_the_splice() {
	// From G6's review. Type 130, by either side. The force close comes first, with its
	// commitment transaction on the old funding not yet confirmed, and the splice transaction
	// confirms instead: the closer's monitor moves to the new funding's commitment transaction,
	// which pays the fee (39,179 to the wallet, 109,727 to the provider). And the other way:
	// the splice confirms, the force close is on the new funding, and the splice's block is
	// reorganized out: the closer's monitor moves back to the old funding's commitment
	// transaction, which pays the balances before the purchase (40,000 and 59,056), no fee.
	// Again with both nodes restarted between the signatures and the close.
	for closer in [Closer::Wallet, Closer::Provider] {
		for reorg in [false, true] {
			for reload in [false, true] {
				do_blip36_g6_force_close_races_the_splice(closer, reorg, reload);
			}
		}
	}
}

fn do_blip36_g6_force_close_races_the_splice(closer: Closer, reorg: bool, reload: bool) {
	println!("closer {closer:?}, reorg {reorg}, reload {reload}");
	let payment_type = 130;
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let (provider_persister, wallet_persister);
	let (provider_chain_monitor, wallet_chain_monitor);
	let (provider_reload, wallet_reload);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let channel_id = blip36_g5_network(&nodes, payment_type);
	let before = before(&nodes, channel_id);
	let handshake = blip36_g5_purchase_awaiting_signatures(&nodes, channel_id, payment_type);
	let moves = moves(&handshake, payment_type);
	let signed = blip36_sign_splice_transaction(&nodes[0], &nodes[1], &handshake);
	let funding_txid = signed.splice_tx.compute_txid();
	if reload {
		restart_both_and_reconnect!(
			nodes,
			channel_id,
			payment_type,
			false,
			(
				provider_persister,
				provider_chain_monitor,
				provider_reload,
				wallet_persister,
				wallet_chain_monitor,
				wallet_reload
			)
		);
	}
	let (provider, wallet) = (&nodes[0], &nodes[1]);
	let provider_id = provider.node.get_our_node_id();
	let wallet_id = wallet.node.get_our_node_id();
	let (closer_node, peer_id) = match closer {
		Closer::Wallet => (wallet, provider_id),
		Closer::Provider => (provider, wallet_id),
	};
	let (provider_new, wallet_new) = new_claimable(&before, &moves);
	// The provider's acceptor fee is a sat more without `grind_signatures`.
	let provider_expected: u64 = if cfg!(feature = "grind_signatures") { 109_727 } else { 109_726 };
	assert_eq!((wallet_new, provider_new), (39_179, provider_expected));
	let on_old = (before.funding_txid, vec![before.wallet_claimable, before.provider_claimable]);
	assert_eq!(on_old.1, vec![40_000, 59_056]);
	let on_new = (funding_txid, vec![wallet_new, provider_new]);
	if reorg {
		mine_transaction(provider, &signed.splice_tx);
		mine_transaction(wallet, &signed.splice_tx);
	}

	let message = "G6".to_owned();
	closer_node
		.node
		.force_close_broadcasting_latest_txn(&channel_id, &peer_id, message.clone())
		.unwrap();
	let reason = ClosureReason::HolderForceClosed { broadcasted_latest_txn: Some(true), message };
	check_closed_event(closer_node, 1, reason, &[peer_id], 100_000);
	check_closed_broadcast(closer_node, 1, true);
	check_added_monitors(closer_node, 1);
	let spends_and_pays = |tx: &Transaction| (tx.input[0].previous_output.txid, pays(tx));
	let bumped = blip36_monitor_asks_for_a_bump(closer_node, &channel_id);
	let first = if reorg { &on_new } else { &on_old };
	assert_eq!(bumped.iter().map(spends_and_pays).collect::<Vec<_>>(), vec![first.clone()]);

	if reorg {
		// The splice's block is reorganized out.
		disconnect_blocks(closer_node, 1);
	} else {
		// The splice transaction confirms instead of the commitment transaction.
		mine_transaction(closer_node, &signed.splice_tx);
	}
	// The closer's monitor now asks to bump the commitment transaction of the funding that is
	// left (some connect styles also ask again for the one before, as at any block).
	let then = if reorg { &on_old } else { &on_new };
	let bumped = blip36_monitor_asks_for_a_bump(closer_node, &channel_id);
	let bumped = bumped.iter().map(spends_and_pays).collect::<Vec<_>>();
	assert_eq!(bumped.last(), Some(then), "{bumped:?}");
	assert!(bumped.iter().all(|b| b == first || b == then), "{bumped:?}");
}

// Case 4: a cooperative close while the purchase is signed and not locked.

#[test]
fn blip36_g6_cooperative_close_waits_for_the_lock_and_pays_the_fee() {
	// Case 4. The purchase is signed and not locked; the wallet starts a cooperative close,
	// then the provider. `shutdown` is exchanged, and nothing follows: a pending splice must
	// complete before a channel is closed cooperatively (`closing_negotiation_ready`), and the
	// purchase still carries its record on both sides. The splice transaction confirms and
	// locks; then `closing_signed` is exchanged, and the closing transaction spends the new
	// funding: it pays the wallet its balance less its share of the mining fee and less the
	// liquidity fee (the provider opened the channel, and pays the closing fee). Types 130 and
	// 128; again with both nodes restarted after the signatures.
	for payment_type in [130, 128] {
		for wallet_starts in [true, false] {
			for reload in [false, true] {
				do_blip36_g6_cooperative_close(payment_type, wallet_starts, reload);
			}
		}
	}
}

fn do_blip36_g6_cooperative_close(payment_type: u8, wallet_starts: bool, reload: bool) {
	println!("payment_type {payment_type}, wallet_starts {wallet_starts}, reload {reload}");
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let (provider_persister, wallet_persister);
	let (provider_chain_monitor, wallet_chain_monitor);
	let (provider_reload, wallet_reload);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let channel_id = blip36_g5_network(&nodes, payment_type);
	let before = before(&nodes, channel_id);

	let handshake = blip36_g5_purchase_awaiting_signatures(&nodes, channel_id, payment_type);
	let moves = moves(&handshake, payment_type);
	let signed = blip36_sign_splice_transaction(&nodes[0], &nodes[1], &handshake);
	assert!(signed.provider_splice_locked.is_none() && signed.wallet_splice_locked.is_none());
	let funding_txid = signed.splice_tx.compute_txid();
	if reload {
		restart_both_and_reconnect!(
			nodes,
			channel_id,
			payment_type,
			false,
			(
				provider_persister,
				provider_chain_monitor,
				provider_reload,
				wallet_persister,
				wallet_chain_monitor,
				wallet_reload
			)
		);
	}
	let (provider, wallet) = (&nodes[0], &nodes[1]);
	let provider_id = provider.node.get_our_node_id();
	let wallet_id = wallet.node.get_our_node_id();

	// `shutdown` is exchanged, and nothing follows it.
	let (starter, starter_id, other, other_id) = if wallet_starts {
		(wallet, wallet_id, provider, provider_id)
	} else {
		(provider, provider_id, wallet, wallet_id)
	};
	starter.node.close_channel(&channel_id, &other_id).unwrap();
	let shutdown = get_event_msg!(starter, MessageSendEvent::SendShutdown, other_id);
	other.node.handle_shutdown(starter_id, &shutdown);
	let shutdown = get_event_msg!(other, MessageSendEvent::SendShutdown, starter_id);
	starter.node.handle_shutdown(other_id, &shutdown);
	for node in [provider, wallet] {
		assert!(node.node.get_and_clear_pending_msg_events().is_empty());
		node.node.timer_tick_occurred();
		assert!(node.node.get_and_clear_pending_msg_events().is_empty());
		assert_eq!(node.node.list_channels().len(), 1);
		assert!(node.tx_broadcaster.txn_broadcast().is_empty());
	}
	// Nor across reconnections, with timer ticks while disconnected: each side sends
	// `channel_reestablish` and its `shutdown` again, and no `closing_signed`.
	for reconnection in 0..3 {
		provider.node.peer_disconnected(wallet_id);
		wallet.node.peer_disconnected(provider_id);
		for _ in 0..3 {
			provider.node.timer_tick_occurred();
			wallet.node.timer_tick_occurred();
		}
		connect_nodes(provider, wallet);
		let mut sent = [Vec::new(), Vec::new()];
		loop {
			let mut relayed = false;
			for (idx, (node, peer)) in
				[(provider, wallet), (wallet, provider)].into_iter().enumerate()
			{
				let node_id = node.node.get_our_node_id();
				for msg_event in node.node.get_and_clear_pending_msg_events() {
					relayed = true;
					match msg_event {
						MessageSendEvent::SendChannelReestablish { msg, .. } => {
							sent[idx].push("channel_reestablish");
							peer.node.handle_channel_reestablish(node_id, &msg);
						},
						MessageSendEvent::SendShutdown { msg, .. } => {
							sent[idx].push("shutdown");
							peer.node.handle_shutdown(node_id, &msg);
						},
						MessageSendEvent::SendChannelUpdate { .. }
						| MessageSendEvent::BroadcastChannelUpdate { .. } => {},
						msg_event => panic!("Unexpected event {msg_event:?} ({reconnection})"),
					}
				}
			}
			if !relayed {
				break;
			}
		}
		assert_eq!(
			sent,
			[["channel_reestablish", "shutdown"], ["channel_reestablish", "shutdown"]]
		);
		for node in [provider, wallet] {
			assert!(node.tx_broadcaster.txn_broadcast().is_empty());
			assert_eq!(node.node.list_channels().len(), 1);
		}
	}
	assert_candidate_carries_the_purchase(&nodes, channel_id, payment_type, &before, &moves);

	// The splice transaction confirms and locks.
	mine_transaction(provider, &signed.splice_tx);
	mine_transaction(wallet, &signed.splice_tx);
	assert!(provider.node.get_and_clear_pending_msg_events().is_empty());
	connect_blocks(provider, ANTI_REORG_DELAY - 1);
	connect_blocks(wallet, ANTI_REORG_DELAY - 1);
	let splice_locked = get_event_msg!(provider, MessageSendEvent::SendSpliceLocked, wallet_id);
	wallet.node.handle_splice_locked(provider_id, &splice_locked);
	let mut msg_events = wallet.node.get_and_clear_pending_msg_events();
	match msg_events.remove(0) {
		MessageSendEvent::SendSpliceLocked { msg, .. } => {
			provider.node.handle_splice_locked(wallet_id, &msg)
		},
		msg_event => panic!("Unexpected event {msg_event:?}"),
	}
	assert!(msg_events.is_empty(), "{msg_events:?}");
	for node in [provider, wallet] {
		let events = node.node.get_and_clear_pending_events();
		assert_eq!(events.len(), 1, "{events:?}");
		assert!(matches!(events[0], Event::ChannelReady { .. }), "{events:?}");
		check_added_monitors(node, 1);
		node.chain_source.remove_watched_by_txid(before.funding_txid);
	}
	let (provider_new, wallet_new) = new_balances_msat(&before, &moves);
	assert_eq!(blip36_balance_msat(provider, wallet, channel_id), provider_new);
	assert_eq!(blip36_balance_msat(wallet, provider, channel_id), wallet_new);

	// Now `closing_signed` is exchanged: the provider, which opened the channel, proposes.
	let closing_signed = get_event_msg!(provider, MessageSendEvent::SendClosingSigned, wallet_id);
	wallet.node.handle_closing_signed(provider_id, &closing_signed);
	let closing_signed = get_event_msg!(wallet, MessageSendEvent::SendClosingSigned, provider_id);
	provider.node.handle_closing_signed(wallet_id, &closing_signed);
	let (_, closing_signed) = get_closing_signed_broadcast(provider, wallet_id);
	wallet.node.handle_closing_signed(provider_id, &closing_signed.unwrap());
	let (_, none) = get_closing_signed_broadcast(wallet, provider_id);
	assert!(none.is_none());

	let new_funding = signed
		.splice_tx
		.output
		.iter()
		.find(|output| output.script_pubkey == handshake.new_funding_script())
		.unwrap()
		.value
		.to_sat();
	assert_eq!(new_funding, 100_000 + moves.added - moves.share);
	for node in [provider, wallet] {
		let mut txn = node.tx_broadcaster.txn_broadcast();
		assert_eq!(txn.len(), 1);
		let closing_tx = txn.remove(0);
		assert_eq!(closing_tx.input.len(), 1);
		assert_eq!(closing_tx.input[0].previous_output.txid, funding_txid);
		// The wallet's output is its balance in the new funding, to the sat; the provider has
		// the rest, less the closing fee.
		let pays = pays(&closing_tx);
		assert_eq!(pays.len(), 2);
		assert_eq!(pays[0], wallet_new / 1000);
		assert_eq!(pays[0], before.wallet_claimable - moves.share - moves.fee);
		let closing_fee = new_funding - pays.iter().sum::<u64>();
		assert_eq!(pays[1], provider_new / 1000 - closing_fee);
		assert!(closing_fee > 0 && closing_fee < 2_000, "{closing_fee}");
	}
	let (starter_reason, other_reason) = (
		ClosureReason::LocallyInitiatedCooperativeClosure,
		ClosureReason::CounterpartyInitiatedCooperativeClosure,
	);
	check_closed_event(starter, 1, starter_reason, &[other_id], new_funding);
	check_closed_event(other, 1, other_reason, &[starter_id], new_funding);
}

// What the monitors report before the lock.

#[test]
fn blip36_g6_claimable_balances_before_the_lock() {
	// §7's "Uncertain" (tested in G6): what each side's monitor reports while the purchase is
	// signed and not locked. Upstream's `Balance::ClaimableOnChannelClose` lists a balance for
	// each funding that can still reach the chain: the old funding's first, with the balances
	// before the purchase, and the new funding's last, which carries the fee (type 130) on
	// both sides. Its `confirmed_balance_candidate_index` names the old funding until the
	// splice transaction confirms, and the new one from that block, before the lock. But
	// `claimable_amount_satoshis`, which sums an application's balance, reports the last
	// candidate's, the new funding's, from the moment the purchase is signed: upstream's
	// documented choice ("the balance we expect to have assuming the latest negotiated splice
	// confirms"). After the lock only the new funding is left. Types 130 and 128; again with
	// both nodes restarted after the signatures.
	for payment_type in [130, 128] {
		for reload in [false, true] {
			do_blip36_g6_claimable_balances_before_the_lock(payment_type, reload);
		}
	}
}

/// The node's balances are one `ClaimableOnChannelClose`, with `candidates` (each with the
/// fee it would pay for its commitment transaction, which the provider pays) and the index of
/// the confirmed one; `claimable_amount_satoshis` is `reported`.
fn assert_claimable_on_close<'a, 'b, 'c>(
	node: &Node<'a, 'b, 'c>, candidates: &[u64], confirmed: usize, reported: u64,
) {
	let balances = node.chain_monitor.chain_monitor.get_claimable_balances(&[]);
	assert_eq!(balances.len(), 1, "{balances:?}");
	match &balances[0] {
		Balance::ClaimableOnChannelClose {
			balance_candidates,
			confirmed_balance_candidate_index,
			..
		} => {
			let amounts = balance_candidates.iter().map(|c| c.amount_satoshis).collect::<Vec<_>>();
			assert_eq!(amounts, candidates);
			assert_eq!(*confirmed_balance_candidate_index, confirmed);
		},
		balance => panic!("Unexpected balance {balance:?}"),
	}
	assert_eq!(balances[0].claimable_amount_satoshis(), reported);
}

fn do_blip36_g6_claimable_balances_before_the_lock(payment_type: u8, reload: bool) {
	println!("payment_type {payment_type}, reload {reload}");
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let (provider_persister, wallet_persister);
	let (provider_chain_monitor, wallet_chain_monitor);
	let (provider_reload, wallet_reload);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let channel_id = blip36_g5_network(&nodes, payment_type);
	let before = before(&nodes, channel_id);

	let handshake = blip36_g5_purchase_awaiting_signatures(&nodes, channel_id, payment_type);
	let moves = moves(&handshake, payment_type);
	// While the round is being signed the provider's monitor knows the old funding only: the
	// wallet's `commitment_signed` has not reached it.
	assert_claimable_on_close(
		&nodes[0],
		&[before.provider_claimable],
		0,
		before.provider_claimable,
	);
	let signed = blip36_sign_splice_transaction(&nodes[0], &nodes[1], &handshake);
	if reload {
		restart_both_and_reconnect!(
			nodes,
			channel_id,
			payment_type,
			false,
			(
				provider_persister,
				provider_chain_monitor,
				provider_reload,
				wallet_persister,
				wallet_chain_monitor,
				wallet_reload
			)
		);
	}
	let (provider, wallet) = (&nodes[0], &nodes[1]);
	let (provider_new, wallet_new) = new_claimable(&before, &moves);
	if payment_type == 130 {
		assert_eq!(wallet_new, 40_000 - moves.share - BLIP36_G4A_FEE_SATS);
	}
	let expected = [
		(provider, before.provider_claimable, provider_new),
		(wallet, before.wallet_claimable, wallet_new),
	];

	// Signed and not confirmed: the old funding is the confirmed one, the new funding's
	// balance is the one reported.
	for (node, old, new) in expected {
		assert_claimable_on_close(node, &[old, new], 0, new);
	}

	// The splice transaction confirms, one block, and is not locked: the new funding is the
	// confirmed one.
	mine_transaction(provider, &signed.splice_tx);
	mine_transaction(wallet, &signed.splice_tx);
	for (node, old, new) in expected {
		assert_claimable_on_close(node, &[old, new], 1, new);
	}

	// It locks: the new funding alone is left.
	let locked = lock_splice_after_blocks(provider, wallet, ANTI_REORG_DELAY - 1);
	assert!(locked.stfu.is_none());
	for (node, _, new) in expected {
		assert_claimable_on_close(node, &[new], 0, new);
	}
}
