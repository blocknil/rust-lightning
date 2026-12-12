// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Blocknil patch (I10): a splice locked before it confirms (`option_zeroconf`, both splice
//! depths 0) leaves the previous funding output unspent on chain until it confirms. The monitor
//! keeps watching it, with its scope, until the splice has `ANTI_REORG_DELAY` confirmations, so a
//! commitment transaction of the previous funding is punished or claimed (BOLT 5: monitor every
//! output that is not irrevocably resolved). Design: infra `docs/notes/blip36-i10-watch-old-funding.md`.

use crate::chain::channelmonitor::{
	Balance, ChannelMonitor, ANTI_REORG_DELAY, LATENCY_GRACE_PERIOD_BLOCKS,
};
use crate::chain::BlockLocator;
use crate::events::bump_transaction::BumpTransactionEvent;
use crate::events::{ClosureReason, Event};
use crate::ln::functional_test_utils::*;
use crate::ln::msgs::BaseMessageHandler;
use crate::ln::msgs::DecodeError;
use crate::ln::splicing_tests::{
	complete_interactive_funding_negotiation, complete_splice_handshake, do_initiate_splice_in,
	initiate_splice_out, lock_splice, r2_abort_built_round, r2_build_splice_out,
	sign_interactive_funding_tx, SignInteractiveFundingTxArgs,
};
use crate::ln::types::ChannelId;
use crate::sign::SignerProvider;
use crate::util::ser::{ReadableArgs, Writeable};
use crate::util::test_channel_signer::TestChannelSigner;
use crate::util::test_utils::WatchtowerPersister;
use crate::util::wallet_utils::WalletSourceSync;

use bitcoin::{Amount, Transaction, TxOut, Txid};

fn zero_conf_splice_config() -> crate::util::config::UserConfig {
	let mut config = test_default_channel_config();
	config.channel_handshake_limits.trust_own_funding_0conf = true;
	config.channel_config.inbound_splice_min_depth = 0;
	config.channel_config.outbound_splice_min_depth = 0;
	config
}

/// Opens a zero-conf channel from node 0 to node 1, pushing 40,000 sats to node 1, and confirms
/// its funding on both.
fn open_confirmed_zero_conf_channel<'a, 'b, 'c, 'd>(
	nodes: &'a [Node<'b, 'c, 'd>], value_sat: u64,
) -> (Transaction, ChannelId) {
	let (funding_tx, channel_id) =
		open_zero_conf_channel_with_value(&nodes[0], &nodes[1], None, value_sat, 40_000_000);
	mine_transaction(&nodes[0], &funding_tx);
	mine_transaction(&nodes[1], &funding_tx);
	nodes[0].node.get_and_clear_pending_msg_events();
	nodes[1].node.get_and_clear_pending_msg_events();
	(funding_tx, channel_id)
}

/// Splices `contribution` in or out from node 0, signs, and exchanges `splice_locked` at once
/// (zero conf). Returns the splice transaction, unconfirmed.
fn zero_conf_splice_and_lock<'a, 'b, 'c, 'd>(
	nodes: &'a [Node<'b, 'c, 'd>], channel_id: ChannelId,
	contribution: crate::ln::funding::FundingContribution, unconfirmed_funding: Option<Txid>,
) -> Transaction {
	let node_id_1 = nodes[1].node.get_our_node_id();
	let new_funding_script = complete_splice_handshake(&nodes[0], &nodes[1]);
	complete_interactive_funding_negotiation(
		&nodes[0],
		&nodes[1],
		channel_id,
		contribution,
		new_funding_script,
	);
	let mut args = SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1]).zero_conf();
	if let Some(txid) = unconfirmed_funding {
		args = args.with_unconfirmed_funding(txid);
	}
	let (splice_tx, splice_locked) = sign_interactive_funding_tx(args);
	expect_splice_pending_event(&nodes[0], &node_id_1);
	assert!(nodes[1].node.get_and_clear_pending_events().is_empty());
	let (splice_locked_for_node_1, _) =
		splice_locked.expect("a zero-conf splice sends splice_locked at signing");
	lock_splice(&nodes[0], &nodes[1], &splice_locked_for_node_1, true, &[]);
	assert_eq!(get_monitor!(nodes[0], channel_id).get_funding_txo().txid, splice_tx.compute_txid());
	splice_tx
}

fn zero_conf_splice_in_and_lock<'a, 'b, 'c, 'd>(
	nodes: &'a [Node<'b, 'c, 'd>], channel_id: ChannelId, unconfirmed_funding: Option<Txid>,
) -> Transaction {
	let contribution =
		do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, Amount::from_sat(50_000));
	zero_conf_splice_and_lock(nodes, channel_id, contribution, unconfirmed_funding)
}

fn watches(node: &Node, channel_id: ChannelId, txid: Txid) -> bool {
	get_monitor!(node, channel_id).get_outputs_to_watch().iter().any(|(t, _)| *t == txid)
}

/// Asserts node 0 closed the channel on seeing a confirmed commitment, and returns what it
/// broadcast.
fn expect_closed_by_commitment(node: &Node, counterparty: &Node) -> Vec<Transaction> {
	let counterparty_id = counterparty.node.get_our_node_id();
	let events = node.node.get_and_clear_pending_events();
	assert!(
		events.iter().any(|event| matches!(
			event,
			Event::ChannelClosed { reason: ClosureReason::CommitmentTxConfirmed, counterparty_node_id, .. }
				if *counterparty_node_id == Some(counterparty_id)
		)),
		"expected a close on the confirmed commitment, got {events:?}"
	);
	// A private channel: no channel update, at most the error for a connected peer.
	let msg_events = node.node.get_and_clear_pending_msg_events();
	assert!(msg_events.len() <= 1, "{msg_events:?}");
	check_added_monitors(node, 1);
	node.tx_broadcaster.txn_broadcast()
}

/// Whether `node` has queued its commitment of `funding_txid` for broadcast: a `ChannelClose` bump
/// event for it (anchors) or a broadcast spending it.
fn commitment_of_funding_queued(node: &Node, funding_txid: Txid) -> bool {
	node.chain_monitor.chain_monitor.rebroadcast_pending_claims();
	let bumped =
		node.chain_monitor.chain_monitor.get_and_clear_pending_events().iter().any(|event| {
			match event {
				Event::BumpTransaction(BumpTransactionEvent::ChannelClose {
					commitment_tx,
					..
				}) => commitment_tx.input[0].previous_output.txid == funding_txid,
				_ => false,
			}
		});
	let txn = node.tx_broadcaster.txn_broadcast();
	bumped || txn.iter().any(|tx| tx.input.iter().any(|i| i.previous_output.txid == funding_txid))
}

/// T1, T3, T5: a revoked commitment of the funding a zero-conf splice replaced is punished while
/// the splice is unconfirmed. `reload`: node 0 is reloaded between the lock and the broadcast.
/// `chained`: a second zero-conf splice locks on top of the first before either confirms, and the
/// revoked commitment is of the original funding.
fn do_test_revoked_ancestor_commitment_punished(reload: bool, chained: bool) {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let config = zero_conf_splice_config();
	let persister;
	let new_chain_monitor;
	let node_0_reloaded;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let (funding_tx, channel_id) = open_confirmed_zero_conf_channel(&nodes, 100_000);
	provide_utxo_reserves(&nodes, 2, Amount::from_sat(100_000));

	// Node 1 has a balance (the push and a payment), and we keep its commitment of the original
	// funding.
	send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
	let revoked_txn = get_local_commitment_txn!(nodes[1], channel_id);
	let revoked_commitment = revoked_txn[0].clone();
	check_spends!(revoked_commitment, funding_tx);

	let splice_tx = zero_conf_splice_in_and_lock(&nodes, channel_id, None);
	let funding_txid = funding_tx.compute_txid();
	assert_eq!(
		get_monitor!(nodes[0], channel_id).locked_ancestor_funding_txids(),
		vec![funding_txid]
	);
	assert!(watches(&nodes[0], channel_id, funding_txid));

	if chained {
		// Node 0 rebroadcast the first splice, still unconfirmed, when its lock completed.
		let rebroadcast = nodes[0].tx_broadcaster.txn_broadcast();
		assert!(!rebroadcast.is_empty());
		assert!(rebroadcast.iter().all(|tx| tx.compute_txid() == splice_tx.compute_txid()));
		let splice_tx_2 =
			zero_conf_splice_in_and_lock(&nodes, channel_id, Some(splice_tx.compute_txid()));
		// The second splice spends the first splice's (unconfirmed) funding output.
		assert!(splice_tx_2
			.input
			.iter()
			.any(|input| input.previous_output.txid == splice_tx.compute_txid()));
		assert_eq!(
			get_monitor!(nodes[0], channel_id).locked_ancestor_funding_txids(),
			vec![funding_txid, splice_tx.compute_txid()]
		);
	}

	// An update on the new funding revokes every older commitment, the old funding's included.
	send_payment(&nodes[0], &[&nodes[1]], 1_000_000);

	if reload {
		let node_0_ser = nodes[0].node.encode();
		let mon_ser = get_monitor!(nodes[0], channel_id).encode();
		nodes[1].node.peer_disconnected(nodes[0].node.get_our_node_id());
		reload_node!(
			nodes[0],
			&node_0_ser,
			&[&mon_ser],
			persister,
			new_chain_monitor,
			node_0_reloaded
		);
		assert_eq!(
			get_monitor!(nodes[0], channel_id).locked_ancestor_funding_txids()[0],
			funding_txid
		);
	}

	// Node 1 broadcasts its revoked commitment of the original funding, and it confirms instead of
	// the splice.
	mine_transaction(&nodes[0], &revoked_commitment);
	let txn = expect_closed_by_commitment(&nodes[0], &nodes[1]);
	assert_eq!(get_monitor!(nodes[0], channel_id).confirmed_funding_txid(), funding_txid);
	let justice_tx = txn
		.iter()
		.find(|tx| {
			tx.input
				.iter()
				.any(|input| input.previous_output.txid == revoked_commitment.compute_txid())
		})
		.expect("node 0 must punish the revoked commitment")
		.clone();
	check_spends!(justice_tx, revoked_commitment);
	// The revoked commitment's `to_local` (node 1's balance) is taken.
	assert!(revoked_commitment.output.iter().any(|output| output.value.to_sat() >= 39_000));
	assert!(justice_tx.output.iter().map(|o| o.value.to_sat()).sum::<u64>() > 30_000);
	// The revoked commitment was the old funding's current one at the lock, and is reported as
	// revoked: its `to_local` is ours to claim (review F3).
	let balances = get_monitor!(nodes[0], channel_id).get_claimable_balances();
	assert!(
		balances.iter().any(|balance| matches!(
			balance,
			Balance::CounterpartyRevokedOutputClaimable { amount_satoshis }
				if *amount_satoshis >= 39_000
		)),
		"{balances:?}"
	);

	mine_transaction(&nodes[0], &justice_tx);
	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
	let spendable = nodes[0]
		.chain_monitor
		.chain_monitor
		.get_and_clear_pending_events()
		.into_iter()
		.chain(nodes[0].node.get_and_clear_pending_events())
		.filter(|event| matches!(event, Event::SpendableOutputs { .. }))
		.count();
	assert!(spendable >= 1, "node 0 must be given the justice transaction's output");
	nodes[1].node.get_and_clear_pending_events();
	nodes[1].node.get_and_clear_pending_msg_events();
}

#[test]
fn test_revoked_ancestor_commitment_punished() {
	do_test_revoked_ancestor_commitment_punished(false, false);
}

#[test]
fn test_revoked_ancestor_commitment_punished_after_reload() {
	do_test_revoked_ancestor_commitment_punished(true, false);
}

#[test]
fn test_revoked_ancestor_commitment_punished_chained_splices() {
	do_test_revoked_ancestor_commitment_punished(false, true);
}

/// T2: the counterparty's current commitment of the old funding (no update since the lock), with
/// an HTLC pending each way, confirms instead of the splice. Node 0 claims its HTLC back once it
/// times out, and doesn't keep broadcasting its own commitment of the new funding, which can no
/// longer confirm.
fn do_test_current_ancestor_commitment_claimed(reorged: bool) {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let config = zero_conf_splice_config();
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let (funding_tx, channel_id) = open_confirmed_zero_conf_channel(&nodes, 100_000);
	provide_utxo_reserves(&nodes, 2, Amount::from_sat(100_000));

	send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
	// One HTLC pending each way.
	let (_, hash_0_to_1, ..) = route_payment(&nodes[0], &[&nodes[1]], 5_000_000);
	let (_, hash_1_to_0, ..) = route_payment(&nodes[1], &[&nodes[0]], 3_000_000);
	let htlc_expiry = nodes[0].best_block_info().1 + TEST_FINAL_CLTV + LATENCY_GRACE_PERIOD_BLOCKS;

	// Node 1's current commitment of the old funding. The splice signs the same commitment
	// number on the new funding and nothing is updated after the lock, so it stays valid.
	let commitment = get_local_commitment_txn!(nodes[1], channel_id)[0].clone();
	check_spends!(commitment, funding_tx);
	assert_eq!(commitment.output.len(), 6, "two anchors, two balances, two HTLCs");

	let splice_tx = zero_conf_splice_in_and_lock(&nodes, channel_id, None);

	mine_transaction(&nodes[0], &commitment);
	let txn = expect_closed_by_commitment(&nodes[0], &nodes[1]);
	assert_eq!(
		get_monitor!(nodes[0], channel_id).confirmed_funding_txid(),
		funding_tx.compute_txid()
	);
	// Nothing node 0 broadcasts spends the new (now unconfirmable) funding.
	let splice_txid = splice_tx.compute_txid();
	assert!(txn.iter().all(|tx| tx.input.iter().all(|i| i.previous_output.txid != splice_txid)));

	let commitment_txid = commitment.compute_txid();
	if reorged {
		// T2r: the old commitment is reorged out and the splice confirms instead. The HTLC claims
		// on the old commitment are cancelled: none is broadcast once the HTLC times out.
		disconnect_blocks(&nodes[0], 1);
		mine_transaction(&nodes[0], &splice_tx);
		connect_blocks(&nodes[0], htlc_expiry - nodes[0].best_block_info().1);
		nodes[0].chain_monitor.chain_monitor.rebroadcast_pending_claims();
		nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events();
		let txn = nodes[0].tx_broadcaster.txn_broadcast();
		assert!(
			txn.iter().all(|tx| tx.input.iter().all(|i| i.previous_output.txid != commitment_txid)),
			"no claim on the reorged commitment: {txn:?}"
		);
		nodes[0].node.get_and_clear_pending_events();
		nodes[0].node.get_and_clear_pending_msg_events();
		nodes[1].node.get_and_clear_pending_events();
		nodes[1].node.get_and_clear_pending_msg_events();
		return;
	}

	// Node 0's offered HTLC is claimed back from node 1's commitment once it times out.
	connect_blocks(&nodes[0], htlc_expiry - nodes[0].best_block_info().1);
	let txn = nodes[0].tx_broadcaster.txn_broadcast();
	assert!(
		txn.iter().any(|tx| tx.input.iter().any(|i| i.previous_output.txid == commitment_txid)),
		"node 0 must claim its timed-out HTLC from the old commitment: {txn:?}"
	);
	assert!(txn.iter().all(|tx| tx.input.iter().all(|i| i.previous_output.txid != splice_txid)));
	let _ = (hash_0_to_1, hash_1_to_0);
	nodes[0].node.get_and_clear_pending_events();
	nodes[1].node.get_and_clear_pending_events();
	nodes[1].node.get_and_clear_pending_msg_events();
}

#[test]
fn test_current_ancestor_commitment_claimed() {
	do_test_current_ancestor_commitment_claimed(false);
}

#[test]
fn test_current_ancestor_commitment_claims_cancelled_on_reorg() {
	do_test_current_ancestor_commitment_claimed(true);
}

/// T2b: node 0 had force-closed (its commitment of the new funding is broadcast, and can only
/// confirm once the splice does) when node 1's commitment of the old funding confirms instead.
/// The claim of node 0's commitment is abandoned: rebroadcasting pending claims no longer brings
/// it back.
#[test]
fn test_own_commitment_of_unconfirmable_funding_abandoned() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let config = zero_conf_splice_config();
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_id_1 = nodes[1].node.get_our_node_id();

	let (funding_tx, channel_id) = open_confirmed_zero_conf_channel(&nodes, 100_000);
	provide_utxo_reserves(&nodes, 2, Amount::from_sat(100_000));
	send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
	let commitment = get_local_commitment_txn!(nodes[1], channel_id)[0].clone();
	check_spends!(commitment, funding_tx);

	let splice_tx = zero_conf_splice_in_and_lock(&nodes, channel_id, None);
	let splice_txid = splice_tx.compute_txid();
	nodes[0].tx_broadcaster.txn_broadcast();

	nodes[0]
		.node
		.force_close_broadcasting_latest_txn(&channel_id, &node_id_1, "test".to_owned())
		.unwrap();
	check_added_monitors(&nodes[0], 1);
	nodes[0].node.get_and_clear_pending_events();
	nodes[0].node.get_and_clear_pending_msg_events();
	handle_bump_events(&nodes[0], true, 0);
	let txn = nodes[0].tx_broadcaster.txn_broadcast();
	assert!(
		txn.iter().any(|tx| tx.input.iter().any(|i| i.previous_output.txid == splice_txid)),
		"node 0 broadcasts its commitment of the new funding: {txn:?}"
	);

	mine_transaction(&nodes[0], &commitment);
	assert_eq!(
		get_monitor!(nodes[0], channel_id).confirmed_funding_txid(),
		funding_tx.compute_txid()
	);
	nodes[0].node.get_and_clear_pending_events();
	nodes[0].node.get_and_clear_pending_msg_events();
	nodes[0].tx_broadcaster.txn_broadcast();
	nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events();

	nodes[0].chain_monitor.chain_monitor.rebroadcast_pending_claims();
	connect_blocks(&nodes[0], 3);
	nodes[0].chain_monitor.chain_monitor.rebroadcast_pending_claims();
	let bumps = nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events();
	assert!(
		!bumps.iter().any(|event| matches!(
			event,
			Event::BumpTransaction(BumpTransactionEvent::ChannelClose { .. })
		)),
		"the commitment of the new funding must not be bumped any more: {bumps:?}"
	);
	let txn = nodes[0].tx_broadcaster.txn_broadcast();
	assert!(
		txn.iter().all(|tx| tx.input.iter().all(|i| i.previous_output.txid != splice_txid)),
		"nothing spending the new funding is broadcast any more: {txn:?}"
	);
	nodes[0].node.get_and_clear_pending_events();
	nodes[1].node.get_and_clear_pending_events();
	nodes[1].node.get_and_clear_pending_msg_events();
}

/// T4: a zero-conf splice-out has a single input, the shared one. When it confirms it spends the
/// watched old funding, and must not be read as a close. After `ANTI_REORG_DELAY` confirmations the
/// old funding is no longer watched.
#[test]
fn test_single_input_splice_confirming_is_not_a_close() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let config = zero_conf_splice_config();
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let (funding_tx, channel_id) = open_confirmed_zero_conf_channel(&nodes, 100_000);
	let funding_txid = funding_tx.compute_txid();

	let outputs = vec![TxOut {
		value: Amount::from_sat(10_000),
		script_pubkey: nodes[0].wallet_source.get_change_script().unwrap(),
	}];
	let contribution = initiate_splice_out(&nodes[0], &nodes[1], channel_id, outputs).unwrap();
	let splice_tx = zero_conf_splice_and_lock(&nodes, channel_id, contribution, None);
	assert_eq!(splice_tx.input.len(), 1, "a splice-out spends only the shared input");

	for node in nodes.iter() {
		assert_eq!(
			get_monitor!(node, channel_id).locked_ancestor_funding_txids(),
			vec![funding_txid]
		);
		assert!(watches(node, channel_id, funding_txid));
	}

	for node in nodes.iter() {
		mine_transaction(node, &splice_tx);
		assert!(node.node.get_and_clear_pending_events().is_empty());
		assert!(!get_monitor!(node, channel_id).no_further_updates_allowed());
		assert_eq!(node.node.list_channels().len(), 1);
		assert!(watches(node, channel_id, funding_txid));
	}

	// One block short of final: still watched.
	for node in nodes.iter() {
		connect_blocks(node, ANTI_REORG_DELAY - 2);
		assert!(watches(node, channel_id, funding_txid));
	}
	for node in nodes.iter() {
		connect_blocks(node, 1);
		assert!(get_monitor!(node, channel_id).locked_ancestor_funding_txids().is_empty());
		assert!(!watches(node, channel_id, funding_txid));
		assert_eq!(node.node.list_channels().len(), 1);
		node.node.get_and_clear_pending_msg_events();
	}

	// The channel still works.
	send_payment(&nodes[0], &[&nodes[1]], 1_000_000);
}

/// T6: the old commitment confirms, then its block is reorged out and the splice confirms
/// instead. The monitor is back on the splice's scope, queues its commitment of the splice again
/// (review F1: whether or not it had force-closed itself), and drops the old funding once final.
/// (The justice claim on the reorged revoked commitment stays pending, as upstream: it may be mined
/// again.) Under each way blocks are disconnected
/// (`blocks_disconnected`, `transaction_unconfirmed`, and that followed by `best_block_updated`).
fn do_test_ancestor_commitment_reorged_out(
	style: ConnectStyle, own_force_close: bool, second_deeper_reorg: bool,
) {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let config = zero_conf_splice_config();
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_id_1 = nodes[1].node.get_our_node_id();

	let (funding_tx, channel_id) = open_confirmed_zero_conf_channel(&nodes, 100_000);
	provide_utxo_reserves(&nodes, 2, Amount::from_sat(100_000));
	send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
	let revoked_commitment = get_local_commitment_txn!(nodes[1], channel_id)[0].clone();

	let splice_tx = zero_conf_splice_in_and_lock(&nodes, channel_id, None);
	let splice_txid = splice_tx.compute_txid();
	send_payment(&nodes[0], &[&nodes[1]], 1_000_000);
	nodes[0].tx_broadcaster.txn_broadcast();

	if own_force_close {
		nodes[0]
			.node
			.force_close_broadcasting_latest_txn(&channel_id, &node_id_1, "test".to_owned())
			.unwrap();
		check_added_monitors(&nodes[0], 1);
		nodes[0].node.get_and_clear_pending_events();
		nodes[0].node.get_and_clear_pending_msg_events();
		assert!(commitment_of_funding_queued(&nodes[0], splice_txid));
	}

	*nodes[0].connect_style.borrow_mut() = style;
	mine_transaction(&nodes[0], &revoked_commitment);
	if own_force_close {
		nodes[0].node.get_and_clear_pending_events();
		nodes[0].node.get_and_clear_pending_msg_events();
	} else {
		expect_closed_by_commitment(&nodes[0], &nodes[1]);
	}
	let monitor_funding = |node: &Node| get_monitor!(node, channel_id).confirmed_funding_txid();
	assert_eq!(monitor_funding(&nodes[0]), funding_tx.compute_txid());
	// Events and broadcasts from before the spend was processed (with `best_block_updated` first,
	// the bump of node 0's commitment at the new height comes before the abandon).
	nodes[0].chain_monitor.chain_monitor.get_and_clear_pending_events();
	nodes[0].tx_broadcaster.txn_broadcast();
	assert!(!commitment_of_funding_queued(&nodes[0], splice_txid));

	disconnect_blocks(&nodes[0], 1);
	assert_eq!(monitor_funding(&nodes[0]), splice_txid);
	if second_deeper_reorg {
		// A second reorg, deeper than the first, before the splice confirms (re-check of N4).
		disconnect_blocks(&nodes[0], 1);
		connect_blocks(&nodes[0], 1);
	}

	// Checked once the tip is back at its height: until then the claim on the reorged commitment,
	// whose locktime is the old tip, is not final (the test broadcaster refuses it).
	mine_transaction(&nodes[0], &splice_tx);
	assert!(
		commitment_of_funding_queued(&nodes[0], splice_txid),
		"node 0 must put its commitment of the splice on chain again"
	);
	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
	assert_eq!(monitor_funding(&nodes[0]), splice_txid);
	assert!(get_monitor!(nodes[0], channel_id).locked_ancestor_funding_txids().is_empty());
	assert!(!watches(&nodes[0], channel_id, funding_tx.compute_txid()));
	// Still queued once the splice is final: the claim survived every way of rewinding the tip
	// (re-check N4: with `best_block_updated` after `transaction_unconfirmed`, it was dropped).
	assert!(
		commitment_of_funding_queued(&nodes[0], splice_txid),
		"node 0's commitment of the splice must still be claimed"
	);
	// Balances are read from the splice's scope without a panic.
	let _ = get_monitor!(nodes[0], channel_id).get_claimable_balances();
	nodes[0].node.get_and_clear_pending_events();
	nodes[0].node.get_and_clear_pending_msg_events();
	nodes[1].node.get_and_clear_pending_events();
	nodes[1].node.get_and_clear_pending_msg_events();
}

#[test]
fn test_ancestor_commitment_reorged_out() {
	do_test_ancestor_commitment_reorged_out(ConnectStyle::FullBlockViaListen, false, false);
	do_test_ancestor_commitment_reorged_out(
		ConnectStyle::TransactionsFirstReorgsOnlyTip,
		false,
		false,
	);
	do_test_ancestor_commitment_reorged_out(
		ConnectStyle::BestBlockFirstSkippingBlocks,
		false,
		false,
	);
}

#[test]
fn test_ancestor_commitment_reorged_out_twice() {
	for style in [
		ConnectStyle::FullBlockViaListen,
		ConnectStyle::TransactionsFirstReorgsOnlyTip,
		ConnectStyle::BestBlockFirstSkippingBlocks,
	] {
		do_test_ancestor_commitment_reorged_out(style, false, true);
		do_test_ancestor_commitment_reorged_out(style, true, true);
	}
}

#[test]
fn test_ancestor_commitment_reorged_out_after_own_force_close() {
	do_test_ancestor_commitment_reorged_out(ConnectStyle::FullBlockViaListen, true, false);
	do_test_ancestor_commitment_reorged_out(
		ConnectStyle::TransactionsFirstReorgsOnlyTip,
		true,
		false,
	);
	do_test_ancestor_commitment_reorged_out(
		ConnectStyle::BestBlockFirstSkippingBlocks,
		true,
		false,
	);
}

/// T7: what is written. A monitor with nothing kept carries neither new TLV, so it is written as
/// before the patch. One with a kept funding carries the odd 410411; one closed through a kept
/// funding carries the even 410412, which a build without the patch refuses to read.
#[test]
fn test_locked_ancestor_tlvs() {
	// BigSize encodings of the two types.
	const TYPE_410411: [u8; 5] = [0xfe, 0x00, 0x06, 0x43, 0x2b];
	const TYPE_410412: [u8; 5] = [0xfe, 0x00, 0x06, 0x43, 0x2c];
	let contains = |bytes: &[u8], needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);

	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let config = zero_conf_splice_config();
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let (_, channel_id) = open_confirmed_zero_conf_channel(&nodes, 100_000);
	provide_utxo_reserves(&nodes, 2, Amount::from_sat(100_000));
	send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
	let revoked_commitment = get_local_commitment_txn!(nodes[1], channel_id)[0].clone();

	let encoded = get_monitor!(nodes[0], channel_id).encode();
	assert!(!contains(&encoded, &TYPE_410411));
	assert!(!contains(&encoded, &TYPE_410412));

	zero_conf_splice_in_and_lock(&nodes, channel_id, None);
	send_payment(&nodes[0], &[&nodes[1]], 1_000_000);
	let encoded = get_monitor!(nodes[0], channel_id).encode();
	assert!(contains(&encoded, &TYPE_410411));
	assert!(!contains(&encoded, &TYPE_410412));

	mine_transaction(&nodes[0], &revoked_commitment);
	expect_closed_by_commitment(&nodes[0], &nodes[1]);
	let encoded = get_monitor!(nodes[0], channel_id).encode();
	assert!(contains(&encoded, &TYPE_410411));
	assert!(contains(&encoded, &TYPE_410412));
	nodes[1].node.get_and_clear_pending_events();
	nodes[1].node.get_and_clear_pending_msg_events();
}

/// T7b: a monitor whose `ancestor_funding_spent` names a funding it doesn't keep is refused
/// rather than read (it would make the confirmed scope unknown).
#[test]
fn test_ancestor_spend_of_unknown_funding_refused() {
	const TYPE_410412: [u8; 5] = [0xfe, 0x00, 0x06, 0x43, 0x2c];

	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let config = zero_conf_splice_config();
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let (_, channel_id) = open_confirmed_zero_conf_channel(&nodes, 100_000);
	provide_utxo_reserves(&nodes, 2, Amount::from_sat(100_000));
	send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
	let revoked_commitment = get_local_commitment_txn!(nodes[1], channel_id)[0].clone();
	zero_conf_splice_in_and_lock(&nodes, channel_id, None);
	send_payment(&nodes[0], &[&nodes[1]], 1_000_000);
	mine_transaction(&nodes[0], &revoked_commitment);
	expect_closed_by_commitment(&nodes[0], &nodes[1]);

	let read = |bytes: &[u8]| {
		<(BlockLocator, ChannelMonitor<TestChannelSigner>)>::read(
			&mut &bytes[..],
			(nodes[0].keys_manager, nodes[0].keys_manager),
		)
	};
	let mut encoded = get_monitor!(nodes[0], channel_id).encode();
	assert!(read(&encoded).is_ok());
	let positions: Vec<usize> = encoded
		.windows(TYPE_410412.len())
		.enumerate()
		.filter(|(_, w)| *w == TYPE_410412)
		.map(|(i, _)| i)
		.collect();
	assert_eq!(positions.len(), 1);
	// Type, a one-byte length (68: two txids and a height), then the spent funding's txid.
	let value_start = positions[0] + TYPE_410412.len() + 1;
	assert_eq!(encoded[value_start - 1], 68);
	encoded[value_start] ^= 0xff;
	assert!(matches!(read(&encoded), Err(DecodeError::InvalidValue)));
	nodes[1].node.get_and_clear_pending_events();
	nodes[1].node.get_and_clear_pending_msg_events();
}

/// T8: the `splice_locked` exchange of a zero-conf splice completes only once the splice has a
/// confirmation (a peer reconnecting late, say). The old funding is kept all the same until the
/// splice is `ANTI_REORG_DELAY` deep: a one-block reorg that confirms an old commitment instead is
/// seen (review F2).
#[test]
fn test_lock_after_splice_confirmed_keeps_old_funding() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let config = zero_conf_splice_config();
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_id_1 = nodes[1].node.get_our_node_id();

	let (funding_tx, channel_id) = open_confirmed_zero_conf_channel(&nodes, 100_000);
	let funding_txid = funding_tx.compute_txid();
	provide_utxo_reserves(&nodes, 2, Amount::from_sat(100_000));
	send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
	let old_commitment = get_local_commitment_txn!(nodes[1], channel_id)[0].clone();

	let contribution =
		do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, Amount::from_sat(50_000));
	let new_funding_script = complete_splice_handshake(&nodes[0], &nodes[1]);
	complete_interactive_funding_negotiation(
		&nodes[0],
		&nodes[1],
		channel_id,
		contribution,
		new_funding_script,
	);
	let (splice_tx, splice_locked) = sign_interactive_funding_tx(
		SignInteractiveFundingTxArgs::new(&nodes[0], &nodes[1]).zero_conf(),
	);
	expect_splice_pending_event(&nodes[0], &node_id_1);
	nodes[1].node.get_and_clear_pending_events();
	let (splice_locked_for_node_1, _) = splice_locked.unwrap();

	// The splice confirms on node 0 before node 1 has its `splice_locked`.
	*nodes[0].connect_style.borrow_mut() = ConnectStyle::FullBlockViaListen;
	mine_transaction(&nodes[0], &splice_tx);
	nodes[0].node.get_and_clear_pending_msg_events();
	lock_splice(&nodes[0], &nodes[1], &splice_locked_for_node_1, true, &[]);
	assert_eq!(
		get_monitor!(nodes[0], channel_id).locked_ancestor_funding_txids(),
		vec![funding_txid]
	);
	assert!(watches(&nodes[0], channel_id, funding_txid));

	disconnect_blocks(&nodes[0], 1);
	mine_transaction(&nodes[0], &old_commitment);
	expect_closed_by_commitment(&nodes[0], &nodes[1]);
	assert_eq!(get_monitor!(nodes[0], channel_id).confirmed_funding_txid(), funding_txid);
	nodes[1].node.get_and_clear_pending_events();
	nodes[1].node.get_and_clear_pending_msg_events();
}

/// T9: a watchtower's justice transaction for a commitment of the old funding, revoked after a
/// zero-conf lock, is signed (`sign_to_local_justice_tx` finds the kept funding's parameters).
#[test]
fn test_watchtower_justice_for_ancestor_commitment() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let destination_script_0 =
		chanmon_cfgs[0].keys_manager.get_destination_script([0; 32]).unwrap();
	let destination_script_1 =
		chanmon_cfgs[1].keys_manager.get_destination_script([0; 32]).unwrap();
	let persisters = [
		WatchtowerPersister::new(destination_script_0),
		WatchtowerPersister::new(destination_script_1),
	];
	let node_cfgs = create_node_cfgs_with_persisters(2, &chanmon_cfgs, persisters.iter().collect());
	let config = zero_conf_splice_config();
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);

	let (_, channel_id) = open_confirmed_zero_conf_channel(&nodes, 100_000);
	provide_utxo_reserves(&nodes, 2, Amount::from_sat(100_000));
	send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
	let old_commitment = get_local_commitment_txn!(nodes[1], channel_id)[0].clone();
	zero_conf_splice_in_and_lock(&nodes, channel_id, None);
	send_payment(&nodes[0], &[&nodes[1]], 1_000_000);

	let justice_tx = persisters[0]
		.justice_tx(channel_id, &old_commitment.compute_txid())
		.expect("the watchtower must have a justice transaction for the old funding's commitment");
	check_spends!(justice_tx, old_commitment);
}

/// Test (R2, upstream #5803): the splice transactions a node signed for in rounds that were then
/// aborted (`unmonitored_signed_splice_txids`).
fn signed_unmonitored_splice_txids(node: &Node, peer: &Node, channel_id: ChannelId) -> Vec<Txid> {
	let per_peer_lock;
	let mut peer_state_lock;
	let channel = get_channel_ref!(node, peer, per_peer_lock, peer_state_lock, channel_id);
	channel.as_funded().unwrap().context.unmonitored_signed_splice_txids_for_test().to_vec()
}

/// Test (R2, upstream #5803 with I10): #5803 clears its record of the transactions we signed for
/// in aborted rounds when a splice locks, as every later negotiation spends the new funding
/// output. Under zero conf the lock comes before the splice confirms, while I10 still watches the
/// replaced funding: the record is still cleared, stays cleared across a reload, and the watch is
/// unaffected.
#[test]
fn test_aborted_rounds_record_cleared_at_a_zero_conf_lock() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let config = zero_conf_splice_config();
	let persister;
	let new_chain_monitor;
	let node_1_reloaded;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_id_1 = nodes[1].node.get_our_node_id();

	let (funding_tx, channel_id) = open_confirmed_zero_conf_channel(&nodes, 100_000);
	provide_utxo_reserves(&nodes, 2, Amount::from_sat(100_000));
	let funding_txid = funding_tx.compute_txid();

	// Node 0 builds a splice-out and calls it off. Node 1, which adds nothing, signed it at
	// `tx_complete`, so it keeps the transaction in its record.
	let contribution = r2_build_splice_out(&nodes, 0, channel_id, None);
	let aborted = r2_abort_built_round(&nodes, 0, channel_id, contribution);
	assert_eq!(
		signed_unmonitored_splice_txids(&nodes[1], &nodes[0], channel_id),
		vec![aborted.compute_txid()]
	);
	assert!(signed_unmonitored_splice_txids(&nodes[0], &nodes[1], channel_id).is_empty());

	// A splice-in locks at zero conf, unconfirmed. Both records are empty, and both monitors
	// still watch the funding it replaced.
	let splice_tx = zero_conf_splice_in_and_lock(&nodes, channel_id, None);
	assert_ne!(splice_tx.compute_txid(), aborted.compute_txid());
	for (node, peer) in [(0, 1), (1, 0)] {
		assert!(signed_unmonitored_splice_txids(&nodes[node], &nodes[peer], channel_id).is_empty());
		assert!(watches(&nodes[node], channel_id, funding_txid), "node {node}");
		assert_eq!(
			get_monitor!(nodes[node], channel_id).locked_ancestor_funding_txids(),
			vec![funding_txid]
		);
	}

	// Node 1 restarts: its record is still empty, and the watch is kept.
	let node_1_ser = nodes[1].node.encode();
	let mon_ser = get_monitor!(nodes[1], channel_id).encode();
	nodes[0].node.peer_disconnected(node_id_1);
	reload_node!(nodes[1], &node_1_ser, &[&mon_ser], persister, new_chain_monitor, node_1_reloaded);
	assert!(signed_unmonitored_splice_txids(&nodes[1], &nodes[0], channel_id).is_empty());
	assert!(watches(&nodes[1], channel_id, funding_txid));
	assert_eq!(
		get_monitor!(nodes[1], channel_id).locked_ancestor_funding_txids(),
		vec![funding_txid]
	);
}
