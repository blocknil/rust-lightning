// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Blocknil patch (Fix, #525): a cooperative close survives a restart before its closing
//! transaction confirms.
//!
//! Without the fix, a cooperative close leaves the `ChannelMonitor` open (no closing
//! `ChannelMonitorUpdate`), so a node restarted before the closing transaction confirms finds a
//! monitor with no channel and queues `ChannelForceClosed { should_broadcast: true }` "to ensure
//! missing channel is force closed". Our latest commitment then goes out, and on mainnet it
//! replaced the closing transaction in the mempool (rust-lightning#2238).
//!
//! BOLT 2 (lightning/bolts `1914628`, 02-peer-protocol.md L2474): once the fees agree a node
//! "SHOULD sign and broadcast the final closing transaction"; nothing there or in BOLT 5 asks
//! for our commitment after an agreed close. BOLT 5 (05-onchain.md L59-72) still requires us to
//! watch the funding output until it is irrevocably resolved, so a commitment of the peer's that
//! confirms instead is still claimed (the last test here).
//!
//! The restarted node's disk is either both writes after the close, or the `ChannelManager`
//! written after the close with the monitor as it was before (the order a deferred
//! `ChainMonitor` writes in, as ldk-node runs it).
//!
//! Design: bitcoin-wallet `docs/empty-wallet-force-close.md`.

use crate::chain::channelmonitor::{Balance, ANTI_REORG_DELAY};
use crate::events::{ClosureReason, Event};
use crate::ln::functional_test_utils::*;
use crate::ln::msgs::BaseMessageHandler;
use crate::util::ser::Writeable;

use bitcoin::Transaction;

use core::sync::atomic::Ordering;

/// What the restarted node had written when it stopped.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Disk {
	/// The `ChannelManager` and the `ChannelMonitor`, both after the close.
	BothAfterClose,
	/// The `ChannelManager` after the close; the `ChannelMonitor` as it was before, the closing
	/// update still queued in a deferred `ChainMonitor` when the node stopped.
	ManagerOnly,
}

/// How the funding output ends up spent after the restart.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Resolution {
	/// The agreed closing transaction confirms.
	ClosingTx,
	/// The peer's latest commitment confirms instead (it was published by the peer, or by
	/// someone holding its state): we must still claim our output (BOLT 5).
	PeerCommitment,
}

const CHANNEL_VALUE_SAT: u64 = 100_000;
const MANAGER: &str = "lightning::ln::channelmanager";
const MONITOR: &str = "lightning::chain::channelmonitor";

/// Opens a channel from `nodes[0]` to `nodes[1]`, moves `10_000` sat to `nodes[1]`, closes it
/// cooperatively (the closer is `nodes[1]` if `fundee_closes`), restarts `nodes[restarted]`
/// from `disk` before the closing transaction confirms, and resolves the funding output with
/// `resolution`.
fn do_test_coop_close_restart(
	fundee_closes: bool, restarted: usize, disk: Disk, resolution: Resolution,
) {
	println!(
		"coop close restart: fundee_closes {fundee_closes}, restarted {restarted}, {disk:?}, {resolution:?}"
	);
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = if disk == Disk::ManagerOnly {
		create_node_cfgs_deferred(2, &chanmon_cfgs)
	} else {
		create_node_cfgs(2, &chanmon_cfgs)
	};
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let persister;
	let new_chain_monitor;
	let restarted_manager;
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let other = 1 - restarted;
	let restarted_id = nodes[restarted].node.get_our_node_id();

	let (_, _, channel_id, funding_tx) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, CHANNEL_VALUE_SAT, 0);
	send_payment(&nodes[0], &[&nodes[1]], 10_000_000);

	// The peer's latest commitment, for `Resolution::PeerCommitment`.
	let peer_commitment = get_local_commitment_txn!(nodes[other], channel_id);
	let peer_commitment = peer_commitment[0].clone();

	// What the restarted node held before the close, as a deferred `ChainMonitor` would still
	// have it on disk if the node stopped before flushing.
	let monitor_before_close = get_monitor!(nodes[restarted], channel_id).encode();
	if disk == Disk::ManagerOnly {
		nodes[restarted].chain_monitor.pause_flush.store(true, Ordering::Release);
	}

	let (_, _, closing_tx) =
		close_channel(&nodes[0], &nodes[1], &channel_id, funding_tx.clone(), fundee_closes);
	let (reason_0, reason_1) = if fundee_closes {
		(
			ClosureReason::CounterpartyInitiatedCooperativeClosure,
			ClosureReason::LocallyInitiatedCooperativeClosure,
		)
	} else {
		(
			ClosureReason::LocallyInitiatedCooperativeClosure,
			ClosureReason::CounterpartyInitiatedCooperativeClosure,
		)
	};
	let node_0_id = nodes[0].node.get_our_node_id();
	let node_1_id = nodes[1].node.get_our_node_id();
	check_closed_event(&nodes[0], 1, reason_0, &[node_1_id], CHANNEL_VALUE_SAT);
	check_closed_event(&nodes[1], 1, reason_1, &[node_0_id], CHANNEL_VALUE_SAT);
	assert!(nodes[0].node.list_channels().is_empty());
	assert!(nodes[1].node.list_channels().is_empty());

	// A cooperative close is not an error (upstream #5544, picked).
	for node in nodes.iter() {
		node.logger.assert_log_contains(MANAGER, "Closed channel due to close-required error", 0);
	}

	// The restarted node stops before the closing transaction confirms.
	let manager_encoded = nodes[restarted].node.encode();
	let monitor_encoded = match disk {
		Disk::BothAfterClose => get_monitor!(nodes[restarted], channel_id).encode(),
		Disk::ManagerOnly => monitor_before_close,
	};
	nodes[other].node.peer_disconnected(restarted_id);
	match disk {
		Disk::BothAfterClose => {
			reload_node!(
				nodes[restarted],
				&manager_encoded,
				&[&monitor_encoded],
				persister,
				new_chain_monitor,
				restarted_manager
			);
		},
		Disk::ManagerOnly => {
			reload_node_deferred!(
				nodes[restarted],
				&manager_encoded,
				&[&monitor_encoded],
				persister,
				new_chain_monitor,
				restarted_manager
			);
		},
	}
	nodes[restarted].node.test_process_background_events();
	let chain_monitor = &nodes[restarted].chain_monitor.chain_monitor;
	chain_monitor.flush(chain_monitor.pending_operation_count(), &nodes[restarted].logger);

	// The restart broadcasts nothing: no commitment replaces the closing transaction.
	let broadcast = nodes[restarted].tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0);
	assert!(broadcast.is_empty(), "the restart broadcast {broadcast:?}");
	nodes[restarted].logger.assert_log_contains(
		MANAGER,
		"to ensure missing channel is force closed",
		0,
	);
	// A monitor written before the close gets the closing update, replayed from the
	// `ChannelManager`'s in-flight updates; one written after it needs nothing.
	let replayed = if disk == Disk::ManagerOnly { 1 } else { 0 };
	check_added_monitors(&nodes[restarted], replayed);
	let monitor = get_monitor!(nodes[restarted], channel_id);
	assert!(monitor.no_further_updates_allowed());
	drop(monitor);
	// The monitor was locked exactly once, at the close or at the replay. Its ERROR warning that
	// a holder commitment is left to broadcast by hand is expected at every cooperative close
	// (Esra, 2026-12-16: no field to tell the monitor the close was cooperative).
	nodes[restarted].logger.assert_log_contains(MONITOR, "potentially-unsafe holder commitment", 1);

	match resolution {
		Resolution::ClosingTx => {
			// The closing transaction confirms, and nothing is left to the restarted node.
			mine_transaction(&nodes[restarted], &closing_tx);
			connect_blocks(&nodes[restarted], ANTI_REORG_DELAY - 1);
			assert!(nodes[restarted].tx_broadcaster.txn_broadcasted.lock().unwrap().is_empty());
			assert_eq!(
				nodes[restarted].chain_monitor.chain_monitor.get_claimable_balances(&[]),
				Vec::<Balance>::new()
			);
			assert!(nodes[restarted]
				.chain_monitor
				.chain_monitor
				.get_and_clear_pending_events()
				.is_empty());
		},
		Resolution::PeerCommitment => {
			// BOLT 5: the funding output is still watched, and our output of the peer's
			// commitment is claimed.
			check_spends!(peer_commitment, funding_tx);
			claim_after_peer_commitment(&nodes[restarted], &peer_commitment);
		},
	}
}

/// Mines `peer_commitment` on `node` and checks `node` claims its output of it (both nodes have
/// one above dust).
fn claim_after_peer_commitment(node: &Node, peer_commitment: &Transaction) {
	mine_transaction(node, peer_commitment);
	// The manager has no channel left to close; the monitor resolves the output.
	assert!(node.node.get_and_clear_pending_events().is_empty());
	connect_blocks(node, ANTI_REORG_DELAY - 1);
	let events = node.chain_monitor.chain_monitor.get_and_clear_pending_events();
	let spendable =
		events.iter().filter(|e| matches!(e, Event::SpendableOutputs { .. })).count();
	assert_eq!(spendable, 1, "events: {events:?}");
	// Our own commitment was never broadcast.
	for tx in node.tx_broadcaster.txn_broadcasted.lock().unwrap().iter() {
		assert_ne!(tx.input[0].previous_output, peer_commitment.input[0].previous_output);
	}
}

#[test]
fn coop_close_restart_before_confirmation_keeps_the_closing_tx() {
	for fundee_closes in [false, true] {
		for restarted in [0, 1] {
			for disk in [Disk::BothAfterClose, Disk::ManagerOnly] {
				do_test_coop_close_restart(fundee_closes, restarted, disk, Resolution::ClosingTx);
			}
		}
	}
}

#[test]
fn coop_close_restart_before_confirmation_still_claims_a_peer_commitment() {
	for restarted in [0, 1] {
		for disk in [Disk::BothAfterClose, Disk::ManagerOnly] {
			do_test_coop_close_restart(false, restarted, disk, Resolution::PeerCommitment);
		}
	}
}
