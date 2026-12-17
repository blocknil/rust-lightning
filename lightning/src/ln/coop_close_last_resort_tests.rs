// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Blocknil patch (LDK API, bitcoin-wallet #526): the cooperative closing transaction in the
//! `ChannelMonitor`, and the guarded last resort after a cooperative close.
//!
//! After #525 a cooperative close locks the monitor without broadcasting, so a closing
//! transaction that never confirms has no exit. Upstream #2238's direction (Matt: "push it out
//! via an update", "rebroadcast in the monitor"): #525's lock update carries the signed closing
//! transaction (an odd TLV on `ChannelForceClosed`), the monitor keeps it (an odd monitor TLV,
//! 410417) and rebroadcasts it while no spend of the funding output is in the chain, a caller
//! can bump it through [`BumpTransactionEvent::CooperativeClose`], and, as BOLT 5's "Failing a
//! Channel" asks when no mutual close at "a sufficient fee" is possible (lightning/bolts
//! `1914628`, `05-onchain.md:145-153`),
//! `ChannelMonitor::unsafe_broadcast_holder_commitment_after_cooperative_close` broadcasts the
//! latest commitment, only for a monitor that holds a cooperative closing transaction: that is
//! what tells a cooperative close from a `fallen_behind` one.
//!
//! The guards on pending or alternative funding and on HTLCs aren't reachable through a
//! cooperative close (it needs no splice pending and no HTLC); they are tested at implementation
//! on a monitor brought there by its own updates.
//!

use crate::chain::channelmonitor::{
	ChannelMonitor, ChannelMonitorUpdate, ChannelMonitorUpdateStep, CooperativeCloseCommitment,
	CooperativeCloseRefusal, ANTI_REORG_DELAY,
};
use crate::chain::transaction::OutPoint;
use crate::chain::{BlockLocator, ChannelMonitorUpdateStatus};
use crate::events::bump_transaction::BumpTransactionEvent;
use crate::events::{ClosureReason, Event};
use crate::ln::functional_test_utils::*;
use crate::ln::msgs::{BaseMessageHandler, ChannelMessageHandler, MessageSendEvent};
use crate::ln::script::ShutdownScript;
use crate::ln::types::ChannelId;
use crate::util::ser::{ReadableArgs, Writeable};
use crate::util::test_channel_signer::{SignerOp, TestChannelSigner};

use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use bitcoin::{CompressedPublicKey, ScriptBuf, Transaction, Txid};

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

/// What `node` sent on chain since the last call: its broadcasts, and the commitment of each
/// `BumpTransactionEvent::ChannelClose` its monitors queued (an anchor channel's commitment goes
/// out through the bump handler, not the broadcaster).
fn broadcast(node: &Node) -> Vec<Transaction> {
	let mut sent = node.tx_broadcaster.txn_broadcasted.lock().unwrap().split_off(0);
	for event in node.chain_monitor.chain_monitor.get_and_clear_pending_events() {
		if let Event::BumpTransaction(BumpTransactionEvent::ChannelClose {
			commitment_tx, ..
		}) = event
		{
			sent.push(commitment_tx);
		}
	}
	sent
}

#[test]
fn the_guarded_broadcast_sends_exactly_the_commitment_named_at_the_coop_close() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let (channel_id, funding, closing_tx, funding_tx) = coop_closed!(nodes);

	let facts = get_monitor!(nodes[0], channel_id).cooperative_close_commitment();
	let latest = get_local_commitment_txn!(nodes[0], channel_id)[0].compute_txid();
	assert_eq!(facts.funding, funding);
	assert_eq!(facts.cooperative_closing_txid, Some(closing_tx.compute_txid()));
	assert_eq!(facts.commitment_txid, latest);
	assert!(facts.locked, "#525's close update locks the monitor");
	assert!(facts.holder_is_funder);
	assert!(!facts.funding_spend_in_chain);
	// F6: our side of the latest commitment, which the last resort would return.
	let to_self = get_local_commitment_txn!(nodes[0], channel_id)[0]
		.output
		.iter()
		.map(|o| o.value.to_sat())
		.max()
		.unwrap();
	assert_eq!(facts.holder_to_self_sats, to_self);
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
		// Facts from after an update this monitor doesn't have: a store rolled back.
		(
			CooperativeCloseCommitment { latest_update_id: facts.latest_update_id + 1, ..facts },
			CooperativeCloseRefusal::UpdateIdBehind,
		),
		(
			CooperativeCloseCommitment { cooperative_closing_txid: Some(other_txid), ..facts },
			CooperativeCloseRefusal::ClosingTxMismatch,
		),
		(
			CooperativeCloseCommitment { cooperative_closing_txid: None, ..facts },
			CooperativeCloseRefusal::ClosingTxMismatch,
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
	assert!(
		get_monitor!(nodes[0], channel_id).cooperative_close_commitment().funding_spend_in_chain
	);
	assert_eq!(
		fire(&nodes[0], channel_id, &facts),
		Err(CooperativeCloseRefusal::FundingSpendInChain)
	);
	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
	assert!(
		get_monitor!(nodes[0], channel_id).cooperative_close_commitment().funding_spend_in_chain
	);
	assert_eq!(
		fire(&nodes[0], channel_id, &facts),
		Err(CooperativeCloseRefusal::FundingSpendInChain)
	);
	// No commitment; at most the closing transaction itself, sent at the block that mines it by
	// a connection style that connects the best block before its transactions.
	let sent = broadcast(&nodes[0]);
	assert!(sent.iter().all(|tx| *tx == closing_tx), "{sent:?}");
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
	// At most the closing transaction, at the block that mines it (connection style).
	let sent = broadcast(&nodes[0]);
	assert!(sent.iter().all(|tx| *tx == closing_tx), "{sent:?}");
	connect_blocks(&nodes[0], 2);
	assert!(
		get_monitor!(nodes[0], channel_id).cooperative_close_commitment().funding_spend_in_chain
	);
	disconnect_blocks(&nodes[0], 3);
	let after = get_monitor!(nodes[0], channel_id).cooperative_close_commitment();
	assert!(!after.funding_spend_in_chain, "the reorg took the spend out");
	assert_eq!(after.commitment_txid, facts.commitment_txid);
	// The reorg alone broadcasts no commitment; the closing transaction goes out again at a
	// replacing block (the monitor rebroadcasts it while no spend is in the chain).
	let sent = broadcast(&nodes[0]);
	assert!(sent.iter().all(|tx| *tx == closing_tx), "the reorg alone sends no commitment: {sent:?}");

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
	broadcast(&nodes[0]);

	let facts = get_monitor!(nodes[0], channel_id).cooperative_close_commitment();
	assert!(!facts.locked);
	assert_eq!(fire(&nodes[0], channel_id, &facts), Err(CooperativeCloseRefusal::NotLocked));
	assert!(broadcast(&nodes[0]).is_empty());
}

// Each of the three closing sites puts the closing transaction it signs on the lock update.

/// The closing transaction `node` broadcast for `chan_id` is the one on the update that locked
/// its monitor (`ChannelForceClosed`, should_broadcast false) and the one the monitor now holds.
fn assert_the_lock_carries_the_broadcast_closing_tx(node: &Node, chan_id: ChannelId) {
	let closing: Vec<Transaction> = node.tx_broadcaster.txn_broadcast();
	assert_eq!(closing.len(), 1, "{closing:?}");
	let closing = &closing[0];
	let updates = node.chain_monitor.monitor_updates.lock().unwrap();
	let lock = updates.get(&chan_id).and_then(|u| u.last()).expect("a lock update");
	match &lock.updates[..] {
		[ChannelMonitorUpdateStep::ChannelForceClosed {
			should_broadcast: false,
			cooperative_closing_tx,
			..
		}] => assert_eq!(cooperative_closing_tx.as_ref(), Some(closing)),
		other => panic!("not #525's lock: {other:?}"),
	}
	drop(updates);
	assert_eq!(get_monitor!(node, chan_id).cooperative_closing_tx().as_ref(), Some(closing));
}

/// What a test that closes by hand leaves behind: the messages that finish the close, its `ChannelClosed`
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
fn the_message_path_lock_carries_the_closing_tx() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_b_id = nodes[1].node.get_our_node_id();
	let (chan_id, response) = up_to_the_counter_proposal!(nodes);
	nodes[0].node.handle_closing_signed(node_b_id, &response);
	assert!(nodes[0].node.list_channels().is_empty());
	assert_the_lock_carries_the_broadcast_closing_tx(&nodes[0], chan_id);
	settle(&nodes);
}

/// The signer-unblocked path (`channelmanager.rs:15799-15808`): the funder accepts the
/// counter-proposal while its signature is unavailable, and broadcasts once the signer returns.
#[test]
fn the_signer_unblocked_lock_carries_the_closing_tx() {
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
	nodes[0].node.signer_unblocked(None);
	assert_the_lock_carries_the_broadcast_closing_tx(&nodes[0], chan_id);
	settle(&nodes);
}

/// `maybe_generate_initial_closing_signed` (`channelmanager.rs:15943-15950`): the fundee's monitor
/// update (its shutdown script, not committed up front) is in flight when the funder's proposal
/// arrives, so the proposal is held (`pending_counterparty_closing_signed`); the fundee accepts it
/// (the funder's range is one fee, which the fundee picks) and broadcasts once the update
/// completes, when its messages are next polled.
#[test]
fn the_timer_path_lock_carries_the_closing_tx() {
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
	nodes[1].node.get_and_clear_pending_msg_events();
	assert_the_lock_carries_the_broadcast_closing_tx(&nodes[1], chan_id);
	settle(&nodes);
}

/// The monitor's bytes with the closing transaction: its TLV is the odd type 410417 (BigSize
/// `fe 00 06 43 31`), once. Read back, it is the same transaction. With the type renamed to
/// another odd one this build doesn't know (410419), the monitor still reads, without it: what
/// a reader without #526 (r10, #525's fork) does with 410417, by the same TLV rule.
#[test]
fn the_closing_tx_is_kept_in_an_odd_monitor_tlv_that_an_older_reader_skips() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let (channel_id, _, closing_tx, _) = coop_closed!(nodes);
	let bytes = get_monitor!(nodes[0], channel_id).encode();
	let read = |bytes: &[u8]| {
		let mut reader = bytes;
		let (_, monitor) = <(BlockLocator, ChannelMonitor<TestChannelSigner>)>::read(
			&mut reader,
			(nodes[0].keys_manager, nodes[0].keys_manager),
		)
		.unwrap();
		assert!(reader.is_empty());
		monitor
	};
	const TYPE_410417: [u8; 5] = [0xfe, 0x00, 0x06, 0x43, 0x31];
	let at: Vec<usize> =
		bytes.windows(5).enumerate().filter(|(_, w)| *w == TYPE_410417).map(|(i, _)| i).collect();
	assert_eq!(at.len(), 1, "the closing transaction's TLV, once");
	assert_eq!(read(&bytes).cooperative_closing_tx(), Some(closing_tx));

	let mut unknown = bytes.clone();
	unknown[at[0] + 4] = 0x33;
	assert_eq!(read(&unknown).cooperative_closing_tx(), None, "skipped, as an older reader does");
	settle(&nodes);
}

/// Only #525's cooperative close lock carries a closing transaction: a force close holds none,
/// nor does a lock with none on it (the shape of a `fallen_behind` close), and the last resort
/// refuses both before anything else is looked at.
#[test]
fn a_monitor_locked_by_any_other_close_holds_no_closing_tx_and_never_fires() {
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &[None, None, None]);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);
	let node_b_id = nodes[1].node.get_our_node_id();

	// A force close.
	let (_, _, forced, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, CHANNEL_VALUE_SAT, 0);
	nodes[0]
		.node
		.force_close_broadcasting_latest_txn(&forced, &node_b_id, "test".to_string())
		.unwrap();
	check_closed_broadcast(&nodes[0], 1, true);
	check_added_monitors(&nodes[0], 1);
	nodes[0].node.get_and_clear_pending_events();
	assert_eq!(get_monitor!(nodes[0], forced).cooperative_closing_tx(), None);
	let facts = get_monitor!(nodes[0], forced).cooperative_close_commitment();
	assert_eq!(facts.cooperative_closing_txid, None);
	assert_eq!(
		fire(&nodes[0], forced, &facts),
		Err(CooperativeCloseRefusal::NoCooperativeClosingTx)
	);

	// A lock with no closing transaction on it, applied to the monitor directly.
	let (_, _, locked, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 2, CHANNEL_VALUE_SAT, 0);
	let monitor = get_monitor!(nodes[0], locked);
	let update = ChannelMonitorUpdate {
		update_id: monitor.get_latest_update_id() + 1,
		updates: vec![ChannelMonitorUpdateStep::ChannelForceClosed {
			should_broadcast: false,
			counterparty_failed_htlcs: Vec::new(),
			cooperative_closing_tx: None,
		}],
		channel_id: Some(locked),
	};
	monitor
		.update_monitor(&update, &nodes[0].tx_broadcaster, &nodes[0].fee_estimator, nodes[0].logger)
		.unwrap();
	let facts = monitor.cooperative_close_commitment();
	drop(monitor);
	assert!(facts.locked);
	assert_eq!(facts.cooperative_closing_txid, None);
	broadcast(&nodes[0]);
	assert_eq!(
		fire(&nodes[0], locked, &facts),
		Err(CooperativeCloseRefusal::NoCooperativeClosingTx)
	);
	assert!(broadcast(&nodes[0]).is_empty());
	settle(&nodes);
}

/// F1 (re-review): a monitor locked with no closing transaction (a `fallen_behind` close's shape)
/// never takes one from a later update: the tx is dropped with an error, and the last resort
/// still refuses the monitor.
#[test]
fn a_closing_tx_on_a_later_update_is_dropped_by_a_monitor_locked_without_one() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let (_, _, channel_id, funding_tx) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, CHANNEL_VALUE_SAT, 0);
	let monitor = get_monitor!(nodes[0], channel_id);
	let funding = OutPoint { txid: funding_tx.compute_txid(), index: 0 };
	// A transaction spending the funding output alone: what a closing transaction looks like.
	let mut spend = funding_tx.clone();
	spend.input = vec![bitcoin::TxIn {
		previous_output: funding.into_bitcoin_outpoint(),
		..Default::default()
	}];
	for carried in [None, Some(spend)] {
		let update = ChannelMonitorUpdate {
			update_id: monitor.get_latest_update_id() + 1,
			updates: vec![ChannelMonitorUpdateStep::ChannelForceClosed {
				should_broadcast: false,
				counterparty_failed_htlcs: Vec::new(),
				cooperative_closing_tx: carried,
			}],
			channel_id: Some(channel_id),
		};
		let _ = monitor.update_monitor(
			&update,
			&nodes[0].tx_broadcaster,
			&nodes[0].fee_estimator,
			nodes[0].logger,
		);
	}
	assert_eq!(monitor.cooperative_closing_tx(), None);
	let facts = monitor.cooperative_close_commitment();
	drop(monitor);
	assert!(facts.locked);
	assert_eq!(facts.cooperative_closing_txid, None);
	nodes[0].logger.assert_log_contains(
		"lightning::chain::channelmonitor",
		"on an update that doesn't lock the monitor",
		1,
	);
	broadcast(&nodes[0]);
	assert_eq!(
		fire(&nodes[0], channel_id, &facts),
		Err(CooperativeCloseRefusal::NoCooperativeClosingTx)
	);
	assert!(broadcast(&nodes[0]).is_empty());
	settle(&nodes);
}

/// F1 (re-review): the lock's own transaction is kept only if it spends the holder funding outpoint
/// and nothing else.
#[test]
fn a_closing_tx_that_doesnt_spend_the_funding_output_alone_is_dropped() {
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &[None, None, None]);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);
	let (_, _, first, funding_tx) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, CHANNEL_VALUE_SAT, 0);
	let (_, _, second, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 2, CHANNEL_VALUE_SAT, 0);
	let funding = OutPoint { txid: funding_tx.compute_txid(), index: 0 }.into_bitcoin_outpoint();
	let input = |previous_output| bitcoin::TxIn { previous_output, ..Default::default() };
	let other = bitcoin::OutPoint { txid: Txid::from_byte_array([0xab; 32]), vout: 0 };
	let mut two_inputs = funding_tx.clone();
	two_inputs.input = vec![input(funding), input(other)];
	let mut elsewhere = funding_tx.clone();
	elsewhere.input = vec![input(other)];
	// `first`'s funding spent with another input; `second` given `first`'s funding.
	for (channel_id, carried) in [(first, two_inputs), (second, elsewhere)] {
		let monitor = get_monitor!(nodes[0], channel_id);
		let update = ChannelMonitorUpdate {
			update_id: monitor.get_latest_update_id() + 1,
			updates: vec![ChannelMonitorUpdateStep::ChannelForceClosed {
				should_broadcast: false,
				counterparty_failed_htlcs: Vec::new(),
				cooperative_closing_tx: Some(carried),
			}],
			channel_id: Some(channel_id),
		};
		monitor
			.update_monitor(&update, &nodes[0].tx_broadcaster, &nodes[0].fee_estimator, nodes[0].logger)
			.unwrap();
		assert_eq!(monitor.cooperative_closing_tx(), None);
		assert!(monitor.cooperative_close_commitment().locked);
	}
	nodes[0].logger.assert_log_contains(
		"lightning::chain::channelmonitor",
		"doesn't spend the funding output",
		2,
	);
	settle(&nodes);
}

/// F2 (re-review): the update's own encoding, which is on disk in the manager's in-flight updates
/// (and in ldk-node's monitor-update entries), carries the closing transaction as odd TLV 410417
/// once; with it renamed to an unknown odd type (410419) the update still reads, without it, as a
/// reader without #526 reads 410417.
#[test]
fn the_lock_updates_closing_tx_is_an_odd_tlv_that_an_older_reader_skips() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let (channel_id, _, closing_tx, _) = coop_closed!(nodes);
	let lock = nodes[0].chain_monitor.monitor_updates.lock().unwrap()[&channel_id]
		.last()
		.unwrap()
		.clone();
	let bytes = lock.encode();
	let read = |bytes: &[u8]| {
		let mut reader = bytes;
		let update = <ChannelMonitorUpdate as crate::util::ser::Readable>::read(&mut reader).unwrap();
		assert!(reader.is_empty());
		match &update.updates[..] {
			[ChannelMonitorUpdateStep::ChannelForceClosed {
				should_broadcast: false,
				cooperative_closing_tx,
				..
			}] => cooperative_closing_tx.clone(),
			other => panic!("{other:?}"),
		}
	};
	const TYPE_410417: [u8; 5] = [0xfe, 0x00, 0x06, 0x43, 0x31];
	let at: Vec<usize> =
		bytes.windows(5).enumerate().filter(|(_, w)| *w == TYPE_410417).map(|(i, _)| i).collect();
	assert_eq!(at.len(), 1, "the closing transaction's TLV, once");
	assert_eq!(read(&bytes), Some(closing_tx));
	let mut unknown = bytes.clone();
	unknown[at[0] + 4] = 0x33;
	assert_eq!(read(&unknown), None, "skipped, as an older reader does");
	settle(&nodes);
}

/// A later `ChannelForceClosed` (the manager's redundant one at a restart, or one carrying another
/// transaction) never replaces or clears the closing transaction the lock gave the monitor.
#[test]
fn a_later_close_update_never_replaces_the_closing_tx() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let (channel_id, _, closing_tx, funding_tx) = coop_closed!(nodes);
	let monitor = get_monitor!(nodes[0], channel_id);
	for other in [None, Some(funding_tx.clone())] {
		let update = ChannelMonitorUpdate {
			update_id: monitor.get_latest_update_id() + 1,
			updates: vec![ChannelMonitorUpdateStep::ChannelForceClosed {
				should_broadcast: false,
				counterparty_failed_htlcs: Vec::new(),
				cooperative_closing_tx: other,
			}],
			channel_id: Some(channel_id),
		};
		let _ = monitor.update_monitor(
			&update,
			&nodes[0].tx_broadcaster,
			&nodes[0].fee_estimator,
			nodes[0].logger,
		);
		assert_eq!(monitor.cooperative_closing_tx().as_ref(), Some(&closing_tx));
	}
	drop(monitor);
	settle(&nodes);
}

/// The monitor rebroadcasts the closing transaction at each block while no spend of the funding
/// output is in the chain; not while one is (under six confirmations as well); again once a reorg
/// takes it out. The 30 s timer (`rebroadcast_pending_claims`) sends it only once after a start
/// (F10, re-review): a monitor just read sends it at its first tick, and not again until a block.
#[test]
fn the_monitor_rebroadcasts_the_closing_tx_while_no_spend_is_in_the_chain() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let (channel_id, _, closing_tx, _) = coop_closed!(nodes);
	let sent_closing = |node: &Node| broadcast(node).contains(&closing_tx);

	connect_blocks(&nodes[0], 1);
	assert!(sent_closing(&nodes[0]), "at a block");
	nodes[0].chain_monitor.chain_monitor.rebroadcast_pending_claims();
	assert!(!sent_closing(&nodes[0]), "not at every timer tick");

	// A monitor read back, as at a start: its first timer tick sends it, the next doesn't.
	let bytes = get_monitor!(nodes[0], channel_id).encode();
	let (_, read) = <(BlockLocator, ChannelMonitor<TestChannelSigner>)>::read(
		&mut &bytes[..],
		(nodes[0].keys_manager, nodes[0].keys_manager),
	)
	.unwrap();
	let tick = || {
		read.rebroadcast_pending_claims(nodes[0].tx_broadcaster, nodes[0].fee_estimator, nodes[0].logger)
	};
	tick();
	assert!(sent_closing(&nodes[0]), "at the first tick after a start");
	tick();
	assert!(!sent_closing(&nodes[0]), "once");

	mine_transaction(&nodes[0], &closing_tx);
	// A connection style that connects the best block before its transactions sends it at the
	// block that mines it, before the monitor sees the spend.
	broadcast(&nodes[0]);
	connect_blocks(&nodes[0], 2);
	nodes[0].chain_monitor.chain_monitor.rebroadcast_pending_claims();
	assert!(!sent_closing(&nodes[0]), "in the chain");

	disconnect_blocks(&nodes[0], 3);
	connect_blocks(&nodes[0], 1);
	assert!(sent_closing(&nodes[0]), "reorganised out");
	settle(&nodes);
}

/// B3: once the last resort fired, the monitor neither rebroadcasts the closing transaction nor
/// offers a bump of it: the commitment's package replaces it.
#[test]
fn after_the_last_resort_the_closing_tx_is_neither_rebroadcast_nor_bumped() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let (channel_id, _, closing_tx, _) = coop_closed!(nodes);
	let facts = get_monitor!(nodes[0], channel_id).cooperative_close_commitment();
	assert!(fire(&nodes[0], channel_id, &facts).is_ok());
	broadcast(&nodes[0]);
	connect_blocks(&nodes[0], 1);
	nodes[0].chain_monitor.chain_monitor.rebroadcast_pending_claims();
	assert!(!broadcast(&nodes[0]).contains(&closing_tx));
	assert!(get_monitor!(nodes[0], channel_id).cooperative_close_bump_event(5_000).is_none());
	settle(&nodes);
}

/// The bump event: the closing transaction, its real fee (the funding value less its outputs),
/// and our output of it (paying our shutdown script), with the closing txid as the claim id; none
/// once its spend is in the chain.
#[test]
fn the_bump_event_names_our_output_and_the_closing_txs_real_fee() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let (channel_id, _, closing_tx, _) = coop_closed!(nodes);
	let event = get_monitor!(nodes[0], channel_id).cooperative_close_bump_event(5_000);
	match event {
		Some(BumpTransactionEvent::CooperativeClose {
			channel_id: id,
			claim_id,
			package_target_feerate_sat_per_1000_weight,
			closing_tx: tx,
			closing_tx_fee_satoshis,
			holder_output,
			..
		}) => {
			assert_eq!(id, channel_id);
			assert_eq!(tx, closing_tx);
			assert_eq!(package_target_feerate_sat_per_1000_weight, 5_000);
			assert_eq!(claim_id.0, closing_tx.compute_txid().to_byte_array());
			let outputs: u64 = closing_tx.output.iter().map(|o| o.value.to_sat()).sum();
			assert_eq!(closing_tx_fee_satoshis, CHANNEL_VALUE_SAT - outputs);
			assert_eq!(holder_output.outpoint.txid, closing_tx.compute_txid());
			let ours = &closing_tx.output[holder_output.outpoint.vout as usize];
			assert_eq!(&holder_output.output, ours);
			// Ours: not the output paying the peer, which got the 10,000 sat.
			assert_ne!(ours.value.to_sat(), 10_000);
		},
		other => panic!("{other:?}"),
	}
	mine_transaction(&nodes[0], &closing_tx);
	assert!(get_monitor!(nodes[0], channel_id).cooperative_close_bump_event(5_000).is_none());
	settle(&nodes);
}

/// The handler: a channel closed to the test wallet's own script, so the wallet can sign our
/// output. Handling the event broadcasts the closing transaction and one child spending our
/// output, together, at the package feerate or above.
#[test]
fn a_bump_event_is_handled_into_the_closing_tx_and_its_child_as_one_package() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	// No upfront shutdown script, so the close can name the wallet's.
	let mut config = test_default_channel_config();
	config.channel_handshake_config.commit_upfront_shutdown_pubkey = false;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config), None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_b_id = nodes[1].node.get_our_node_id();
	// The test wallet of nodes[0]: `create_network`'s key for node 0.
	let wallet_key = SecretKey::from_slice(&[1; 32]).unwrap();
	let wallet_pubkey = CompressedPublicKey(wallet_key.public_key(&Secp256k1::new()));
	let wallet_script = ScriptBuf::new_p2wpkh(&wallet_pubkey.wpubkey_hash());
	let (_, _, channel_id, _) =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, CHANNEL_VALUE_SAT, 0);
	nodes[0]
		.node
		.close_channel_with_feerate_and_script(
			&channel_id,
			&node_b_id,
			None,
			Some(ShutdownScript::new_p2wpkh(&wallet_pubkey.wpubkey_hash())),
		)
		.unwrap();
	let node_a_id = nodes[0].node.get_our_node_id();
	let shutdown_a = take_msg!(nodes[0], SendShutdown, node_b_id);
	nodes[1].node.handle_shutdown(node_a_id, &shutdown_a);
	let shutdown_b = take_msg!(nodes[1], SendShutdown, node_a_id);
	nodes[0].node.handle_shutdown(node_b_id, &shutdown_b);
	let proposal = take_msg!(nodes[0], SendClosingSigned, node_b_id);
	nodes[1].node.handle_closing_signed(node_a_id, &proposal);
	let response = take_msg!(nodes[1], SendClosingSigned, node_a_id);
	nodes[0].node.handle_closing_signed(node_b_id, &response);
	let closing_tx = nodes[0].tx_broadcaster.txn_broadcast().pop().unwrap();
	let ours = closing_tx.output.iter().position(|o| o.script_pubkey == wallet_script).unwrap();
	nodes[0].wallet_source.add_utxo(closing_tx.clone(), ours as u32);

	let feerate = 10_000;
	let event = get_monitor!(nodes[0], channel_id).cooperative_close_bump_event(feerate).unwrap();
	nodes[0].bump_tx_handler.handle_event(&event);
	let sent = nodes[0].tx_broadcaster.txn_broadcast();
	assert_eq!(sent.len(), 2, "{sent:?}");
	assert_eq!(sent[0], closing_tx);
	let child = &sent[1];
	check_spends!(child, closing_tx);
	let outputs: u64 = closing_tx.output.iter().map(|o| o.value.to_sat()).sum();
	let fee = CHANNEL_VALUE_SAT - outputs + closing_tx.output[ours].value.to_sat()
		- child.output.iter().map(|o| o.value.to_sat()).sum::<u64>();
	let weight = closing_tx.weight().to_wu() + child.weight().to_wu();
	assert!(fee * 1000 / weight >= feerate as u64, "{fee} sat over {weight} WU");
	settle(&nodes);
}
