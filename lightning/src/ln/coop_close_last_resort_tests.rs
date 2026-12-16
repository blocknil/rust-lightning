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
//! transaction that never confirms has no exit. BOLT 5's "Failing a Channel" (lightning/bolts
//! `1914628`, `05-onchain.md:145-153`) uses a mutual close only with "a sufficient fee", and
//! otherwise the node "MUST broadcast the *last commitment transaction*" unless it "knows or
//! assumes its channel state is outdated"; its rationale: the only reason not to use the mutual
//! close is "if the fee offered was too small for it to be processed". The method broadcasts
//! exactly the commitment the caller recorded at the close, and refuses anything else under the
//! monitor's lock.
//!
//! What it can't refuse on its own: a monitor locked because the peer proved us behind looks the
//! same (no field, Esra's choice at #525). That is ldk-node's journal guard and the caller's
//! record (bitcoin-wallet `docs/coop-close-rescue.md` §6), tested there.
//!
//! The guards on pending or alternative funding and on HTLCs aren't reachable through a
//! cooperative close (it needs no splice pending and no HTLC); they are tested at implementation
//! on a monitor brought there by its own updates.
//!
//! Also here, though they need no new method and run against r10's code: one test per closing
//! broadcast site (`internal_closing_signed`, the signer-unblocked path, and
//! `maybe_generate_initial_closing_signed`) that a `ChannelManager` write started from inside the
//! broadcast of a `CooperativeClose` transaction only completes after that broadcast returned.
//! ldk-node's journal (F1) rests on it: a manager written without the channel is encoded after its
//! journal write was registered.
//!
//! CHECKPOINT (2026-12-16, after the checkpoint review): both methods are `unimplemented!`, and
//! the tests of them fail on them. The three ordering tests need no new code and pass against r10
//! with #525's r2.

use crate::chain::chaininterface::TransactionType;
use crate::chain::channelmonitor::{
	CooperativeCloseCommitment, CooperativeCloseRefusal, ANTI_REORG_DELAY,
};
use crate::chain::transaction::OutPoint;
use crate::chain::ChannelMonitorUpdateStatus;
use crate::events::ClosureReason;
use crate::ln::functional_test_utils::*;
use crate::ln::msgs::{BaseMessageHandler, ChannelMessageHandler, MessageSendEvent};
use crate::util::test_channel_signer::SignerOp;
use crate::util::test_utils::ON_BROADCAST;

use bitcoin::hashes::Hash;
use bitcoin::{Transaction, Txid};

use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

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
	assert!(!facts.funding_spend_in_chain);
	assert!(broadcast(&nodes[0]).is_empty(), "reading the facts broadcasts nothing");

	assert_eq!(fire(&nodes[0], channel_id, &facts), Ok(latest));
	let sent = broadcast(&nodes[0]);
	assert!(sent.iter().any(|tx| tx.compute_txid() == latest), "{sent:?}");
	check_spends!(sent.iter().find(|tx| tx.compute_txid() == latest).unwrap(), funding_tx);

	// Again: the monitor has signed its commitment for broadcast now, and every other check
	// passed. Another commitment is still refused for what it is.
	assert_eq!(fire(&nodes[0], channel_id, &facts), Err(CooperativeCloseRefusal::AlreadyBroadcast));
	let other = CooperativeCloseCommitment { commitment_txid: Txid::all_zeros(), ..facts };
	assert_eq!(
		fire(&nodes[0], channel_id, &other),
		Err(CooperativeCloseRefusal::CommitmentMismatch)
	);
	assert!(broadcast(&nodes[0]).is_empty());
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

/// A spend of the funding output in the chain is refused, under `ANTI_REORG_DELAY` and past it.
#[test]
fn a_funding_spend_in_the_chain_is_refused() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let (channel_id, _funding, closing_tx, _) = coop_closed!(nodes);
	let facts = get_monitor!(nodes[0], channel_id).cooperative_close_commitment();

	mine_transaction(&nodes[0], &closing_tx);
	assert!(get_monitor!(nodes[0], channel_id).cooperative_close_commitment().funding_spend_in_chain);
	assert_eq!(
		fire(&nodes[0], channel_id, &facts),
		Err(CooperativeCloseRefusal::FundingSpendInChain)
	);
	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
	assert!(get_monitor!(nodes[0], channel_id).cooperative_close_commitment().funding_spend_in_chain);
	assert_eq!(
		fire(&nodes[0], channel_id, &facts),
		Err(CooperativeCloseRefusal::FundingSpendInChain)
	);
	assert!(broadcast(&nodes[0]).is_empty());
	settle(&nodes);
}

/// B1 (checkpoint review): the closing transaction confirms and its block is disconnected. The
/// monitor still has `funding_spend_seen` (never reset), but no spend is in the chain any more, so
/// the last resort is open again and fires the recorded commitment.
#[test]
fn a_funding_spend_reorganised_out_no_longer_refuses() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let (channel_id, _funding, closing_tx, _) = coop_closed!(nodes);
	let facts = get_monitor!(nodes[0], channel_id).cooperative_close_commitment();

	mine_transaction(&nodes[0], &closing_tx);
	connect_blocks(&nodes[0], 2);
	assert!(get_monitor!(nodes[0], channel_id).cooperative_close_commitment().funding_spend_in_chain);
	disconnect_blocks(&nodes[0], 3);
	let after = get_monitor!(nodes[0], channel_id).cooperative_close_commitment();
	assert!(!after.funding_spend_in_chain, "the reorg took the spend out");
	assert_eq!(after.commitment_txid, facts.commitment_txid);
	assert!(broadcast(&nodes[0]).is_empty(), "the reorg alone broadcasts nothing");

	assert_eq!(fire(&nodes[0], channel_id, &facts), Ok(facts.commitment_txid));
	let sent = broadcast(&nodes[0]);
	assert!(sent.iter().any(|tx| tx.compute_txid() == facts.commitment_txid), "{sent:?}");
	settle(&nodes);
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

// The three closing broadcast sites hold the `ChannelManager`'s consistency lock (ldk-node F1).

/// Runs `trigger` while, from inside each of `node`'s broadcasts of a `CooperativeClose`
/// transaction, another thread asks whether a `ChannelManager` write (which takes
/// `total_consistency_lock` for writing) would wait now: a try-lock, answered at once, so the
/// result never depends on timing. Returns whether a closing transaction was broadcast and a
/// write would have waited at every such broadcast.
fn manager_write_waits_for_the_closing_broadcast(node: &Node, trigger: impl FnOnce()) -> bool {
	let (ask, asked) = mpsc::channel::<()>();
	let (answer, answered) = mpsc::channel::<bool>();
	let (ask, answered) = (Mutex::new(ask), Mutex::new(answered));
	let would_wait = Arc::new(Mutex::new(Vec::new()));
	let seen = Arc::clone(&would_wait);
	ON_BROADCAST.with(|hook| {
		*hook.borrow_mut() = Some(Box::new(move |_: &Transaction, tx_type: &TransactionType| {
			if matches!(tx_type, TransactionType::CooperativeClose { .. }) {
				ask.lock().unwrap().send(()).unwrap();
				let waits = answered
					.lock()
					.unwrap()
					.recv_timeout(Duration::from_secs(10))
					.expect("the probe answers");
				seen.lock().unwrap().push(waits);
			}
		}));
	});
	std::thread::scope(|scope| {
		let manager = node.node;
		let probe = scope.spawn(move || {
			while asked.recv().is_ok() {
				answer.send(manager.test_manager_write_would_wait()).unwrap();
			}
		});
		trigger();
		// Dropping the hook drops the asking end, which ends the probe.
		ON_BROADCAST.with(|hook| *hook.borrow_mut() = None);
		probe.join().unwrap();
	});
	let would_wait = would_wait.lock().unwrap().clone();
	!would_wait.is_empty() && would_wait.iter().all(|waits| *waits)
}

/// What an ordering test leaves behind: the messages that finish the close, its `ChannelClosed`
/// events and its monitor updates, which `Node`'s drop checks would otherwise call excess.
fn settle(nodes: &[Node]) {
	for node in nodes {
		node.node.get_and_clear_pending_msg_events();
		node.node.get_and_clear_pending_events();
		node.chain_monitor.added_monitors.lock().unwrap().clear();
	}
}

/// The one `$variant` message `node` sends `peer`, ignoring the channel updates an announced
/// channel broadcasts as it closes.
macro_rules! take_msg {
	($node: expr, $variant: ident, $peer: expr) => {{
		let mut found = None;
		for event in $node.node.get_and_clear_pending_msg_events() {
			match event {
				MessageSendEvent::$variant { node_id, msg }
					if node_id == $peer && found.is_none() =>
				{
					found = Some(msg)
				},
				MessageSendEvent::BroadcastChannelUpdate { .. } => {},
				other => panic!("unexpected message event {other:?}"),
			}
		}
		found.expect(stringify!($variant))
	}};
}

/// A channel from `nodes[0]` closed by it, up to `nodes[1]`'s counter-proposal, which the caller
/// delivers. Returns the channel id and that `closing_signed`.
macro_rules! up_to_the_counter_proposal {
	($nodes: ident) => {{
		let node_a_id = $nodes[0].node.get_our_node_id();
		let node_b_id = $nodes[1].node.get_our_node_id();
		let (_, _, chan_id, _) = create_announced_chan_between_nodes(&$nodes, 0, 1);
		send_payment(&$nodes[0], &[&$nodes[1]], 8_000_000);
		$nodes[0].node.close_channel(&chan_id, &node_b_id).unwrap();
		let shutdown_a = take_msg!($nodes[0], SendShutdown, node_b_id);
		$nodes[1].node.handle_shutdown(node_a_id, &shutdown_a);
		let shutdown_b = take_msg!($nodes[1], SendShutdown, node_a_id);
		$nodes[0].node.handle_shutdown(node_b_id, &shutdown_b);
		let proposal = take_msg!($nodes[0], SendClosingSigned, node_b_id);
		$nodes[1].node.handle_closing_signed(node_a_id, &proposal);
		let response = take_msg!($nodes[1], SendClosingSigned, node_a_id);
		(chan_id, response)
	}};
}

/// `internal_closing_signed` (`channelmanager.rs:14101-14110`): the funder accepts the
/// counter-proposal and broadcasts while handling the message.
#[test]
fn the_message_path_broadcast_holds_the_manager_write() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_b_id = nodes[1].node.get_our_node_id();
	let (_chan_id, response) = up_to_the_counter_proposal!(nodes);
	assert!(manager_write_waits_for_the_closing_broadcast(&nodes[0], || {
		nodes[0].node.handle_closing_signed(node_b_id, &response);
	}));
	assert!(nodes[0].node.list_channels().is_empty());
	settle(&nodes);
}

/// The signer-unblocked path (`channelmanager.rs:15799-15808`): the funder accepts the
/// counter-proposal while its signature is unavailable, and broadcasts once the signer returns.
#[test]
fn the_signer_unblocked_broadcast_holds_the_manager_write() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_b_id = nodes[1].node.get_our_node_id();
	let (chan_id, response) = up_to_the_counter_proposal!(nodes);
	nodes[0].disable_channel_signer_op(&node_b_id, &chan_id, SignerOp::SignClosingTransaction);
	nodes[0].node.handle_closing_signed(node_b_id, &response);
	assert!(nodes[0].tx_broadcaster.txn_broadcast().is_empty());
	nodes[0].enable_channel_signer_op(&node_b_id, &chan_id, SignerOp::SignClosingTransaction);
	assert!(manager_write_waits_for_the_closing_broadcast(&nodes[0], || {
		nodes[0].node.signer_unblocked(None);
	}));
	settle(&nodes);
}

/// `maybe_generate_initial_closing_signed` (`channelmanager.rs:15943-15950`): the fundee's monitor
/// update (its shutdown script, not committed up front) is in flight when the funder's proposal
/// arrives, so the proposal is held (`pending_counterparty_closing_signed`); the fundee accepts it
/// (the funder's range is one fee, which the fundee picks) and broadcasts once the update
/// completes, when its messages are next polled.
#[test]
fn the_timer_path_broadcast_holds_the_manager_write() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	// The funder's range is one fee (no force-close avoidance on top, one feerate for every
	// target), so its first proposal is its maximum, which the fundee picks and accepts.
	let mut funder_config = test_default_channel_config();
	funder_config.channel_config.force_close_avoidance_max_fee_satoshis = 0;
	let mut fundee_config = test_default_channel_config();
	fundee_config.channel_handshake_config.commit_upfront_shutdown_pubkey = false;
	let node_chanmgrs =
		create_node_chanmgrs(2, &node_cfgs, &[Some(funder_config), Some(fundee_config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_a_id = nodes[0].node.get_our_node_id();
	let node_b_id = nodes[1].node.get_our_node_id();
	let (_, _, chan_id, _) = create_announced_chan_between_nodes(&nodes, 0, 1);
	send_payment(&nodes[0], &[&nodes[1]], 8_000_000);
	nodes[0].node.close_channel(&chan_id, &node_b_id).unwrap();
	let shutdown_a = take_msg!(nodes[0], SendShutdown, node_b_id);
	chanmon_cfgs[1].persister.set_update_ret(ChannelMonitorUpdateStatus::InProgress);
	nodes[1].node.handle_shutdown(node_a_id, &shutdown_a);
	check_added_monitors(&nodes[1], 1);
	let shutdown_b = take_msg!(nodes[1], SendShutdown, node_a_id);
	nodes[0].node.handle_shutdown(node_b_id, &shutdown_b);
	let proposal = take_msg!(nodes[0], SendClosingSigned, node_b_id);
	nodes[1].node.handle_closing_signed(node_a_id, &proposal);
	assert!(
		nodes[1].tx_broadcaster.txn_broadcast().is_empty(),
		"held while the update is in flight"
	);
	chanmon_cfgs[1].persister.set_update_ret(ChannelMonitorUpdateStatus::Completed);
	nodes[1].chain_monitor.complete_sole_pending_chan_update(&chan_id);
	assert!(manager_write_waits_for_the_closing_broadcast(&nodes[1], || {
		nodes[1].node.get_and_clear_pending_msg_events();
	}));
	settle(&nodes);
}
