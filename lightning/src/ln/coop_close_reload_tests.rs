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
//! confirms instead is still claimed, and a revoked one punished.
//!
//! The restarted node's disk is either both writes after the close, or the `ChannelManager`
//! written after the close with the monitor as it was before (the order a deferred
//! `ChainMonitor` writes in, as ldk-node runs it).
//!
//! With the fix, a closing transaction that never confirms has no exit of its own: nothing
//! rebroadcasts it and nothing force closes. [`Resolution::Never`] records that; the escape is
//! bitcoin-wallet#526, which must ship with or before this patch.
//!
//! Design: bitcoin-wallet `docs/empty-wallet-force-close.md`.

use crate::chain::channelmonitor::{Balance, ANTI_REORG_DELAY};
use crate::events::{ClosureReason, Event};
use crate::ln::functional_test_utils::*;
use crate::ln::msgs::{self, BaseMessageHandler, ChannelMessageHandler, MessageSendEvent};
use crate::ln::types::ChannelId;
use crate::sign::SpendableOutputDescriptor;
use crate::util::ser::Writeable;

use bitcoin::{OutPoint, Transaction};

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

/// How the funding output ends up spent after the restart, as the restarted node sees it.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Resolution {
	/// The agreed closing transaction confirms.
	ClosingTx,
	/// The closing transaction confirms, is reorged out, then confirms again.
	ClosingTxReorged,
	/// The peer's latest commitment confirms instead: our output of it is claimed (BOLT 5).
	PeerCommitment,
	/// A commitment the peer has revoked confirms instead: it is punished (BOLT 5).
	RevokedPeerCommitment,
	/// The closing transaction never reaches a block (its broadcast lost, the peer withholding
	/// it): nothing is broadcast, and the balance stays in the funding output. #526's case.
	Never,
}

const CHANNEL_VALUE_SAT: u64 = 100_000;
const MANAGER: &str = "lightning::ln::channelmanager";
const MONITOR: &str = "lightning::chain::channelmonitor";
/// The first of the monitor's three ERROR lines for `ChannelForceClosed { should_broadcast:
/// false }` with no holder commitment signed. Expected once per cooperative close on each side
/// (Esra, 2026-12-16: no field tells the monitor the close was cooperative).
const MANUAL_ACTION_WARNING: &str = "potentially-unsafe holder commitment";

/// The nodes commit to a shutdown script at the open (`upfront_shutdown`), or give it only at
/// the close, as our app and provider do (`commit_upfront_shutdown_pubkey = false`): the close
/// then also sends each monitor a `ShutdownScript` update.
///
/// Opens a channel from `nodes[0]` to `nodes[1]`, moves 10,000 sat then 5,000 sat to `nodes[1]`
/// (so both sides have an output in every commitment, and the peer has a revoked one), closes it
/// cooperatively (the closer is `nodes[1]` if `fundee_closes`), restarts `nodes[restarted]` from
/// `disk` before the closing transaction confirms, and resolves the funding output with
/// `resolution`.
fn do_test_coop_close_restart(
	upfront_shutdown: bool, fundee_closes: bool, restarted: usize, disk: Disk,
	resolution: Resolution,
) {
	println!(
		"coop close restart: upfront_shutdown {upfront_shutdown}, fundee_closes {fundee_closes}, \
		restarted {restarted}, {disk:?}, {resolution:?}"
	);
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = if disk == Disk::ManagerOnly {
		create_node_cfgs_deferred(2, &chanmon_cfgs)
	} else {
		create_node_cfgs(2, &chanmon_cfgs)
	};
	// Declared before the managers, which borrow them after the reload.
	let persister;
	let new_chain_monitor;
	let mut config = test_default_channel_config();
	config.channel_handshake_config.commit_upfront_shutdown_pubkey = upfront_shutdown;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let restarted_manager;
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let other = 1 - restarted;
	let restarted_id = nodes[restarted].node.get_our_node_id();

	let (_, _, channel_id, funding_tx) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, CHANNEL_VALUE_SAT, 0);
	let funding_outpoint = OutPoint { txid: funding_tx.compute_txid(), vout: 0 };
	send_payment(&nodes[0], &[&nodes[1]], 10_000_000);
	// The peer's commitment of this state, revoked by the next payment.
	let revoked_peer_commitment = get_local_commitment_txn!(nodes[other], channel_id)[0].clone();
	send_payment(&nodes[0], &[&nodes[1]], 5_000_000);
	let peer_commitment = get_local_commitment_txn!(nodes[other], channel_id)[0].clone();
	assert_ne!(peer_commitment.compute_txid(), revoked_peer_commitment.compute_txid());

	// What the restarted node held before the close locked it, as a deferred `ChainMonitor`
	// would still have it on disk if the node stopped before flushing. A shutdown script given at
	// the close is in it: `closing_signed` waits for that update to persist.
	let mut monitor_before_close = Vec::new();
	let closer = if fundee_closes { 1 } else { 0 };
	let closing_tx = coop_close(&nodes, closer, &channel_id, &funding_tx, || {
		let chain_monitor = &nodes[restarted].chain_monitor.chain_monitor;
		chain_monitor.flush(chain_monitor.pending_operation_count(), &nodes[restarted].logger);
		monitor_before_close = get_monitor!(nodes[restarted], channel_id).encode();
		if disk == Disk::ManagerOnly {
			nodes[restarted].chain_monitor.pause_flush.store(true, Ordering::Release);
		}
	});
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
	// The close's monitor updates, checked below, after the restart's broadcast: that is what
	// fails without the fix.
	let added_at_close: Vec<usize> = nodes
		.iter()
		.map(|node| node.chain_monitor.added_monitors.lock().unwrap().split_off(0).len())
		.collect();

	// A cooperative close is not an error (upstream #5544).
	for node in nodes.iter() {
		node.logger.assert_log_contains(MANAGER, "Closed channel due to close-required error", 0);
	}
	// The manual-action warnings each side's monitor logged at the close, checked after the
	// restart's broadcast.
	let other_monitor = &nodes[other].chain_monitor.chain_monitor;
	other_monitor.flush(other_monitor.pending_operation_count(), &nodes[other].logger);
	let warned_at_close: Vec<usize> =
		nodes.iter().map(|node| log_count(node, MONITOR, MANUAL_ACTION_WARNING)).collect();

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
	if disk == Disk::ManagerOnly {
		// The replayed update is the close's own, which doesn't broadcast; the read's "missing
		// channel" `should_broadcast: true` is dropped as its duplicate.
		*nodes[restarted].chain_monitor.expect_channel_force_closed.lock().unwrap() =
			Some((channel_id, false));
	}
	nodes[restarted].node.test_process_background_events();
	let chain_monitor = &nodes[restarted].chain_monitor.chain_monitor;
	chain_monitor.flush(chain_monitor.pending_operation_count(), &nodes[restarted].logger);

	// The restart broadcasts nothing: no commitment replaces the closing transaction.
	let broadcast = nodes[restarted].tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0);
	assert!(broadcast.is_empty(), "the restart broadcast {broadcast:?}");
	// The channels have anchors, so a holder commitment would go out through a
	// `BumpTransactionEvent::ChannelClose` rather than the broadcaster: none is queued.
	let bumps = chain_monitor.get_and_clear_pending_events();
	assert!(bumps.is_empty(), "the restart queued {bumps:?}");
	// The read logs the "missing channel" force close when the monitor on disk isn't locked
	// yet (`ManagerOnly`), before it finds the replayed update and drops its own as a duplicate
	// (`channelmanager.rs:22174-22205`); with the monitor locked on disk it queues nothing.
	let queued_log = if disk == Disk::ManagerOnly { 1 } else { 0 };
	nodes[restarted].logger.assert_log_contains(
		MANAGER,
		"to ensure missing channel is force closed",
		queued_log,
	);
	// Each side's close sent its monitor one update, the lock, and one more for a shutdown
	// script given at the close.
	let per_close = if upfront_shutdown { 1 } else { 2 };
	assert_eq!(added_at_close, vec![per_close, per_close]);
	// A monitor written before the close gets the closing update, replayed from the
	// `ChannelManager`'s in-flight updates; one written after it needs nothing.
	let replayed = if disk == Disk::ManagerOnly { 1 } else { 0 };
	// The payee's restart claims its payment again from the preimage in the monitor, as upstream
	// does at every startup until the monitor is archived: a `PaymentClaimed` event and a
	// post-close preimage update, unrelated to the close.
	let reclaimed = if restarted == 1 { 1 } else { 0 };
	check_added_monitors(&nodes[restarted], replayed + reclaimed);
	let events = nodes[restarted].node.get_and_clear_pending_events();
	assert_eq!(events.len(), reclaimed, "events: {events:?}");
	assert!(events.iter().all(|e| matches!(e, Event::PaymentClaimed { .. })), "{events:?}");
	let monitor = get_monitor!(nodes[restarted], channel_id);
	assert!(monitor.no_further_updates_allowed());
	// #526: the reloaded monitor holds the closing transaction, from the monitor written after
	// the close (`BothAfterClose`) or from the close's update replayed out of the manager's
	// in-flight updates (`ManagerOnly`), which carries it.
	assert_eq!(monitor.cooperative_closing_tx().as_ref(), Some(&closing_tx), "{disk:?}");
	drop(monitor);
	// Each monitor is locked exactly once, which logs the manual-action warning once (expected):
	// the other node's and, on the restarted node, at the close, or at the replay in
	// `ManagerOnly` (its queued update was not applied before it stopped).
	let mut expected_at_close = vec![1, 1];
	if disk == Disk::ManagerOnly {
		expected_at_close[restarted] = 0;
	}
	assert_eq!(warned_at_close, expected_at_close);
	nodes[restarted].logger.assert_log_contains(MONITOR, MANUAL_ACTION_WARNING, 1);
	nodes[other].logger.assert_log_contains(MONITOR, MANUAL_ACTION_WARNING, 1);
	assert!(nodes[restarted].chain_monitor.expect_channel_force_closed.lock().unwrap().is_none());

	// The nodes reconnect: neither has the channel, so no `channel_reestablish` goes either way
	// and nothing is closed again (a side still holding it would get the bogus reestablish and
	// force close).
	let init = msgs::Init {
		features: nodes[0].node.init_features(),
		networks: None,
		remote_network_address: None,
		option_will_fund: Default::default(),
	};
	let other_id = nodes[other].node.get_our_node_id();
	nodes[other].node.peer_connected(restarted_id, &init, true).unwrap();
	nodes[restarted].node.peer_connected(other_id, &init, false).unwrap();
	for node in [&nodes[0], &nodes[1]] {
		for event in node.node.get_and_clear_pending_msg_events() {
			assert!(
				!matches!(
					event,
					MessageSendEvent::SendChannelReestablish { .. }
						| MessageSendEvent::HandleError { .. }
				),
				"{event:?}"
			);
		}
	}
	assert!(nodes[restarted].tx_broadcaster.txn_broadcasted.lock().unwrap().is_empty());

	let node = &nodes[restarted];
	match resolution {
		Resolution::ClosingTx => closing_tx_resolves(node, &closing_tx),
		Resolution::ClosingTxReorged => {
			mine_transaction(node, &closing_tx);
			disconnect_blocks(node, 1);
			// Nothing reacts to the reorg itself: no commitment, and no rebroadcast of the closing
			// transaction until the next block (#526).
			assert_only_the_closing_tx(node, &closing_tx);
			closing_tx_resolves(node, &closing_tx);
		},
		Resolution::PeerCommitment => {
			check_spends!(peer_commitment, funding_tx);
			mine_transaction(node, &peer_commitment);
			assert!(node.node.get_and_clear_pending_events().is_empty());
			connect_blocks(node, ANTI_REORG_DELAY - 1);
			let events = node.chain_monitor.chain_monitor.get_and_clear_pending_events();
			let spendable =
				events.iter().filter(|e| matches!(e, Event::SpendableOutputs { .. })).count();
			assert_eq!(spendable, 1, "events: {events:?}");
			assert_no_spend_of(node, funding_outpoint, &closing_tx);
		},
		Resolution::RevokedPeerCommitment => {
			check_spends!(revoked_peer_commitment, funding_tx);
			mine_transaction(node, &revoked_peer_commitment);
			assert!(node.node.get_and_clear_pending_events().is_empty());
			// The justice transaction takes the peer's output of its revoked commitment.
			let revoked_txid = revoked_peer_commitment.compute_txid();
			let justice = node
				.tx_broadcaster
				.txn_broadcasted
				.lock()
				.unwrap()
				.iter()
				.filter(|tx| tx.input.iter().any(|i| i.previous_output.txid == revoked_txid))
				.count();
			assert!(justice >= 1, "no justice transaction");
			assert_no_spend_of(node, funding_outpoint, &closing_tx);
			connect_blocks(node, ANTI_REORG_DELAY - 1);
			node.chain_monitor.chain_monitor.get_and_clear_pending_events();
		},
		Resolution::Never => {
			// A day of blocks and timer ticks: no commitment goes out, and the balance waits in
			// the funding output. Without the fix, the restart's commitment was this case's only
			// (accidental) exit; #526 is the real one. #526's monitor sends the closing
			// transaction again, at each block and nothing else.
			for _ in 0..144 {
				connect_blocks(node, 1);
				node.node.timer_tick_occurred();
				node.chain_monitor.chain_monitor.rebroadcast_pending_claims();
			}
			let sent = node.tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0);
			assert_eq!(sent.len(), 144, "each block; the timer adds none once a block sent it");
			assert!(sent.iter().all(|tx| *tx == closing_tx), "{sent:?}");
			let balances = node.chain_monitor.chain_monitor.get_claimable_balances(&[]);
			assert!(
				balances.iter().any(|b| matches!(b, Balance::ClaimableOnChannelClose { .. })),
				"balances: {balances:?}"
			);
			assert!(node.chain_monitor.chain_monitor.get_and_clear_pending_events().is_empty());
		},
	}
	nodes[restarted].node.get_and_clear_pending_msg_events();
}

/// Closes `channel_id` cooperatively from `nodes[closer]`. Both `shutdown`s are handled first, so
/// a shutdown script given at the close has its monitor update persisted; then `before_signing`
/// runs (to stop a monitor's writes before the close locks it), and the nodes exchange
/// `closing_signed` until both have broadcast the same closing transaction, which it returns.
fn coop_close(
	nodes: &[Node], closer: usize, channel_id: &ChannelId, funding_tx: &Transaction,
	before_signing: impl FnOnce(),
) -> Transaction {
	let ids = [nodes[0].node.get_our_node_id(), nodes[1].node.get_our_node_id()];
	let peer = 1 - closer;
	nodes[closer].node.close_channel(channel_id, &ids[peer]).unwrap();
	let shutdown = get_event_msg!(nodes[closer], MessageSendEvent::SendShutdown, ids[peer]);
	nodes[peer].node.handle_shutdown(ids[closer], &shutdown);
	before_signing();
	loop {
		let mut delivered = false;
		for from in [closer, peer] {
			let to = 1 - from;
			for event in nodes[from].node.get_and_clear_pending_msg_events() {
				match event {
					MessageSendEvent::SendShutdown { node_id, msg } => {
						assert_eq!(node_id, ids[to]);
						nodes[to].node.handle_shutdown(ids[from], &msg);
					},
					MessageSendEvent::SendClosingSigned { node_id, msg } => {
						assert_eq!(node_id, ids[to]);
						nodes[to].node.handle_closing_signed(ids[from], &msg);
					},
					MessageSendEvent::BroadcastChannelUpdate { msg, .. } => {
						assert_eq!(msg.contents.channel_flags & 2, 2);
					},
					_ => panic!("unexpected {event:?}"),
				}
				delivered = true;
			}
		}
		if !delivered {
			break;
		}
	}
	// The close queued nothing on chain beyond the closing transaction: no commitment, which
	// with anchors would go out as a `BumpTransactionEvent::ChannelClose`.
	for node in nodes {
		let events = node.chain_monitor.chain_monitor.get_and_clear_pending_events();
		assert!(events.is_empty(), "the close queued {events:?}");
	}
	let mut closing_txs = nodes.iter().map(|node| {
		let broadcast = node.tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0);
		assert_eq!(broadcast.len(), 1, "{broadcast:?}");
		broadcast.into_iter().next().unwrap()
	});
	let closing_tx = closing_txs.next().unwrap();
	assert_eq!(Some(&closing_tx), closing_txs.next().as_ref());
	check_spends!(closing_tx, funding_tx);
	closing_tx
}

/// How many lines `node` logged in `module` containing `needle`.
fn log_count(node: &Node, module: &str, needle: &str) -> usize {
	let lines = node.logger.lines.lock().unwrap();
	lines.iter().filter(|((m, l), _)| *m == module && l.contains(needle)).map(|(_, c)| *c).sum()
}

/// Mines `closing_tx` on `node`: nothing is broadcast, and nothing is left to it. The monitor
/// reports the node's own output of the closing transaction, which pays its shutdown script, as
/// a `StaticOutput` (upstream does for every confirmed close).
fn closing_tx_resolves(node: &Node, closing_tx: &Transaction) {
	mine_transaction(node, closing_tx);
	connect_blocks(node, ANTI_REORG_DELAY - 1);
	assert_only_the_closing_tx(node, closing_tx);
	assert_eq!(node.chain_monitor.chain_monitor.get_claimable_balances(&[]), Vec::<Balance>::new());
	let events = node.chain_monitor.chain_monitor.get_and_clear_pending_events();
	let closing_txid = closing_tx.compute_txid();
	match &events[..] {
		[Event::SpendableOutputs { outputs, .. }] => match &outputs[..] {
			[SpendableOutputDescriptor::StaticOutput { outpoint, .. }] => {
				assert_eq!(outpoint.txid, closing_txid)
			},
			_ => panic!("outputs: {outputs:?}"),
		},
		_ => panic!("events: {events:?}"),
	}
}

/// `node` broadcast nothing but (#526) the closing transaction: the monitor rebroadcasts it at a
/// block, and a connection style that connects the best block before its transactions sends it
/// once at the block that mines it, before the monitor sees the spend. Clears the broadcasts.
fn assert_only_the_closing_tx(node: &Node, closing_tx: &Transaction) {
	let sent = node.tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0);
	assert!(sent.iter().all(|tx| tx == closing_tx), "{sent:?}");
}

/// `node` never broadcast a transaction spending `funding_outpoint`: our own commitment never
/// went out.
fn assert_no_spend_of(node: &Node, funding_outpoint: OutPoint, closing_tx: &Transaction) {
	for tx in node.tx_broadcaster.txn_broadcasted.lock().unwrap().iter().filter(|tx| *tx != closing_tx) {
		assert!(tx.input.iter().all(|i| i.previous_output != funding_outpoint), "broadcast {tx:?}");
	}
}

/// Every test runs all 16 cases: shutdown script at the open or at the close, funder or fundee
/// closing, either node restarted, either disk.
fn for_each_case(resolution: Resolution) {
	for upfront_shutdown in [true, false] {
		for fundee_closes in [false, true] {
			for restarted in [0, 1] {
				for disk in [Disk::BothAfterClose, Disk::ManagerOnly] {
					do_test_coop_close_restart(
						upfront_shutdown,
						fundee_closes,
						restarted,
						disk,
						resolution,
					);
				}
			}
		}
	}
}

#[test]
fn coop_close_restart_before_confirmation_keeps_the_closing_tx() {
	for_each_case(Resolution::ClosingTx);
}

#[test]
fn coop_close_restart_then_closing_tx_reorged_out_and_back() {
	for_each_case(Resolution::ClosingTxReorged);
}

#[test]
fn coop_close_restart_before_confirmation_still_claims_a_peer_commitment() {
	for_each_case(Resolution::PeerCommitment);
}

#[test]
fn coop_close_restart_before_confirmation_still_punishes_a_revoked_peer_commitment() {
	for_each_case(Resolution::RevokedPeerCommitment);
}

/// Records the gap #526 closes: after the fix a closing transaction that never confirms has no
/// exit at all.
#[test]
fn coop_close_restart_with_the_closing_tx_lost_broadcasts_nothing_until_526() {
	for_each_case(Resolution::Never);
}
