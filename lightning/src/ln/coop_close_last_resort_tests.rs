// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Blocknil patch (LDK API, bitcoin-wallet #526): the guarded last resort after a cooperative
//! close, `ChannelMonitor::unsafe_broadcast_holder_commitment_after_cooperative_close`.
//!
//! After #525 a cooperative close locks the monitor without broadcasting, so a closing
//! transaction that never confirms has no exit. BOLT 2's rationale names the fallback ("the final
//! commitment transaction can be spent"), and BOLT 5 says the mutual close isn't used only when
//! "the fee offered was too small for it to be processed". The method broadcasts exactly the
//! commitment the caller recorded at the close, and refuses anything else under the monitor's
//! lock.
//!
//! What it can't refuse on its own: a monitor locked because the peer proved us behind looks the
//! same (no field, Esra's choice at #525). That is ldk-node's journal guard and the caller's
//! record (bitcoin-wallet `docs/coop-close-rescue.md` §6), tested there.
//!
//! The guards on pending or alternative funding and on HTLCs aren't reachable through a
//! cooperative close (it needs no splice pending and no HTLC); they are tested at implementation
//! on a monitor brought there by its own updates.
//!
//! CHECKPOINT (2026-12-16): both methods are `unimplemented!`; every test fails on them.

use crate::chain::channelmonitor::{CooperativeCloseCommitment, CooperativeCloseRefusal};
use crate::chain::transaction::OutPoint;
use crate::events::ClosureReason;
use crate::ln::functional_test_utils::*;

use bitcoin::hashes::Hash;
use bitcoin::{Transaction, Txid};

const CHANNEL_VALUE_SAT: u64 = 100_000;

/// Two nodes, a channel from `nodes[0]` with 10,000 sat moved to `nodes[1]`, closed cooperatively
/// by `nodes[0]`. Returns the channel id, the funding outpoint, the closing transaction (which the
/// test never mines unless it says so) and the funding transaction.
macro_rules! coop_closed {
	($nodes: ident) => {{
		let (_, _, channel_id, funding_tx) =
			create_announced_chan_between_nodes_with_value(&$nodes, 0, 1, CHANNEL_VALUE_SAT, 0);
		send_payment(&$nodes[0], &[&$nodes[1]], 10_000_000);
		let (_, _, closing_tx) =
			close_channel(&$nodes[0], &$nodes[1], &channel_id, funding_tx.clone(), false);
		let node_0_id = $nodes[0].node.get_our_node_id();
		let node_1_id = $nodes[1].node.get_our_node_id();
		check_closed_event(
			&$nodes[0],
			1,
			ClosureReason::LocallyInitiatedCooperativeClosure,
			&[node_1_id],
			CHANNEL_VALUE_SAT,
		);
		check_closed_event(
			&$nodes[1],
			1,
			ClosureReason::CounterpartyInitiatedCooperativeClosure,
			&[node_0_id],
			CHANNEL_VALUE_SAT,
		);
		$nodes[0].tx_broadcaster.txn_broadcasted.lock().unwrap().clear();
		let funding = OutPoint { txid: funding_tx.compute_txid(), index: 0 };
		(channel_id, funding, closing_tx, funding_tx)
	}};
}

fn fire(
	node: &Node, channel_id: crate::ln::types::ChannelId, expected: &CooperativeCloseCommitment,
) -> Result<Txid, CooperativeCloseRefusal> {
	get_monitor!(node, channel_id).unsafe_broadcast_holder_commitment_after_cooperative_close(
		expected,
		node.tx_broadcaster,
		node.fee_estimator,
		node.logger,
	)
}

fn broadcast(node: &Node) -> Vec<Transaction> {
	node.tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0)
}

#[test]
fn the_guarded_broadcast_sends_exactly_the_commitment_named_at_the_coop_close() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let (channel_id, funding, _closing_tx, funding_tx) = coop_closed!(nodes);

	let facts = get_monitor!(nodes[0], channel_id).cooperative_close_commitment();
	let latest = get_local_commitment_txn!(nodes[0], channel_id)[0].compute_txid();
	assert_eq!(facts.funding, funding);
	assert_eq!(facts.commitment_txid, latest);
	assert!(facts.locked, "#525's close update locks the monitor");
	assert!(facts.holder_is_funder);
	assert!(!facts.funding_spend_seen);
	assert!(broadcast(&nodes[0]).is_empty(), "reading the facts broadcasts nothing");

	assert_eq!(fire(&nodes[0], channel_id, &facts), Ok(latest));
	let sent = broadcast(&nodes[0]);
	assert!(sent.iter().any(|tx| tx.compute_txid() == latest), "{sent:?}");
	check_spends!(sent.iter().find(|tx| tx.compute_txid() == latest).unwrap(), funding_tx);

	// Once: the monitor has signed its commitment for broadcast now.
	assert_eq!(fire(&nodes[0], channel_id, &facts), Err(CooperativeCloseRefusal::AlreadyBroadcast));
}

#[test]
fn anything_but_the_recorded_commitment_and_funding_is_refused() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let (channel_id, funding, _closing_tx, _) = coop_closed!(nodes);
	let facts = get_monitor!(nodes[0], channel_id).cooperative_close_commitment();

	let other_txid = Txid::from_byte_array([0xab; 32]);
	let cases = [
		(
			CooperativeCloseCommitment { commitment_txid: other_txid, ..facts },
			CooperativeCloseRefusal::CommitmentMismatch,
		),
		(
			CooperativeCloseCommitment {
				funding: OutPoint { index: funding.index + 1, ..funding },
				..facts
			},
			CooperativeCloseRefusal::FundingMismatch,
		),
		(
			CooperativeCloseCommitment {
				funding: OutPoint { txid: other_txid, ..funding },
				..facts
			},
			CooperativeCloseRefusal::FundingMismatch,
		),
		// A record from after an update this monitor doesn't have: a store rolled back.
		(
			CooperativeCloseCommitment { latest_update_id: facts.latest_update_id + 1, ..facts },
			CooperativeCloseRefusal::UpdateIdBehind,
		),
	];
	for (expected, refusal) in cases {
		assert_eq!(fire(&nodes[0], channel_id, &expected), Err(refusal), "{expected:?}");
		assert!(broadcast(&nodes[0]).is_empty(), "{expected:?}");
	}
	// The recorded facts still fire afterwards: a refusal changes nothing.
	assert!(fire(&nodes[0], channel_id, &facts).is_ok());
}

#[test]
fn a_monitor_that_saw_the_funding_spent_is_refused() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let (channel_id, _funding, closing_tx, _) = coop_closed!(nodes);
	let facts = get_monitor!(nodes[0], channel_id).cooperative_close_commitment();

	mine_transaction(&nodes[0], &closing_tx);
	assert!(get_monitor!(nodes[0], channel_id).cooperative_close_commitment().funding_spend_seen);
	assert_eq!(fire(&nodes[0], channel_id, &facts), Err(CooperativeCloseRefusal::FundingSpendSeen));
	assert!(broadcast(&nodes[0]).is_empty());
}

#[test]
fn an_open_channels_monitor_is_refused() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, CHANNEL_VALUE_SAT, 0);
	send_payment(&nodes[0], &[&nodes[1]], 10_000_000);
	nodes[0].tx_broadcaster.txn_broadcasted.lock().unwrap().clear();

	let facts = get_monitor!(nodes[0], channel_id).cooperative_close_commitment();
	assert!(!facts.locked);
	assert_eq!(fire(&nodes[0], channel_id, &facts), Err(CooperativeCloseRefusal::NotLocked));
	assert!(broadcast(&nodes[0]).is_empty());
}
