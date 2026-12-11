// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Blocknil patch (Fix, F9-0): a splice's initial `commitment_signed` waits for a monitor update
//! to complete, so that it leaves only once the round, signed, is written (BOLT 2, bolt02 L1849:
//! the sender "MUST remember the details of this splice transaction").
//!
//! The nodes here write as a node with a background processor does: their monitor updates are
//! queued (a deferred `ChainMonitor`) and flushed only by [`persist`], which first writes the
//! `ChannelManager`. What a node last wrote is its disk; a node is killed by reloading it from
//! its disk, every message it had not delivered lost. Messages are delivered before a node
//! writes whenever they can be, the order least favourable to the fix.
//!
//! Design: infra `docs/notes/blip36-stage-f-f9-0-b-design.md` (§3, §5, §8).

use super::*;

use crate::chain::channelmonitor::ChannelMonitorUpdate;
use crate::util::persist::MonitorUpdatingPersister;
use crate::util::test_utils::TestStore;

use core::cell::{Cell, RefCell};
use core::sync::atomic::Ordering;

/// The provider: the seller of a purchase, the acceptor of every round here.
const PROVIDER: usize = 0;
/// The wallet: the buyer of a purchase, the initiator of every round here.
const WALLET: usize = 1;

/// What a node last wrote.
#[derive(Clone, Debug)]
struct Disk {
	/// Its `ChannelManager`.
	manager: Vec<u8>,
	/// The channel's monitor, with every queued update counted before the manager was written
	/// applied.
	monitor: Vec<u8>,
	/// The funding transactions the written `ChannelManager` holds the node's own signatures
	/// for: the channel's funding, each negotiated candidate, and the round being signed if the
	/// node has signed it.
	signed: Vec<Txid>,
}

/// The state the tests keep beside the two nodes.
struct Harness {
	channel_id: ChannelId,
	disks: RefCell<[Option<Disk>; 2]>,
	/// The round's splice transaction.
	round_txid: Cell<Option<Txid>>,
	/// Transactions a node was asked to sign and has not signed yet.
	to_sign: RefCell<[Option<Transaction>; 2]>,
	/// Whether a node signs when asked; cleared to make a node sign only once the reestablish,
	/// and every message it caused, has been handled.
	may_sign: Cell<[bool; 2]>,
	/// Messages a node sent that have not been delivered yet.
	held: RefCell<[Vec<MessageSendEvent>; 2]>,
	/// Every event a node raised, but those asking it to sign.
	events: RefCell<[Vec<Event>; 2]>,
	tx_aborts_sent: Cell<[usize; 2]>,
	/// Whether a node's `tx_signatures` for the round reached its peer.
	tx_signatures_delivered: Cell<[bool; 2]>,
	/// Whether a node's initial `commitment_signed` for the round reached its peer.
	commitment_signed_delivered: Cell<[bool; 2]>,
	/// The payment type of the seller's purchase, when it was seen on a negotiated candidate of
	/// the round.
	purchase_on_candidate: Cell<Option<u64>>,
}

impl Harness {
	fn new(channel_id: ChannelId) -> Self {
		Harness {
			channel_id,
			disks: RefCell::new([None, None]),
			round_txid: Cell::new(None),
			to_sign: RefCell::new([None, None]),
			may_sign: Cell::new([true, true]),
			held: RefCell::new([Vec::new(), Vec::new()]),
			events: RefCell::new([Vec::new(), Vec::new()]),
			tx_aborts_sent: Cell::new([0, 0]),
			tx_signatures_delivered: Cell::new([false, false]),
			commitment_signed_delivered: Cell::new([false, false]),
			purchase_on_candidate: Cell::new(None),
		}
	}

	fn set_may_sign(&self, node: usize, may_sign: bool) {
		let mut flags = self.may_sign.get();
		flags[node] = may_sign;
		self.may_sign.set(flags);
	}

	fn disk(&self, node: usize) -> Disk {
		self.disks.borrow()[node].clone().expect("the node has written")
	}

	fn disk_holds_round_signed(&self, node: usize) -> bool {
		let round_txid = self.round_txid.get().unwrap();
		self.disks.borrow()[node].as_ref().map_or(false, |disk| disk.signed.contains(&round_txid))
	}
}

fn peer(node: usize) -> usize {
	1 - node
}

/// The funding transactions `nodes[node]` holds its own signatures for now (see
/// [`Disk::signed`]).
fn signed_txids<'a, 'b, 'c>(nodes: &Vec<Node<'a, 'b, 'c>>, node: usize, h: &Harness) -> Vec<Txid> {
	let channels = nodes[node].node.list_channels();
	assert_eq!(channels.len(), 1, "node {node} closed the channel");
	let channel = &channels[0];
	let mut signed = vec![channel.funding_txo.unwrap().txid];
	for candidate in channel.splice_details.iter().flat_map(|details| details.candidates.iter()) {
		if let SpliceCandidateStatus::Negotiated { txid, .. } = candidate.status {
			signed.push(txid);
		}
	}
	let per_peer_lock;
	let mut peer_state_lock;
	let channel = get_channel_ref!(
		&nodes[node],
		&nodes[peer(node)],
		per_peer_lock,
		peer_state_lock,
		h.channel_id
	);
	let session = channel.context().interactive_tx_signing_session.as_ref();
	if let Some(session) = session.filter(|session| session.has_holder_witnesses()) {
		signed.push(session.unsigned_tx().compute_txid());
	}
	signed
}

/// What `nodes[node]`'s `channel_reestablish` names in `next_funding`, by LDK's rule: the round
/// whose signing session is open and has not received `tx_signatures`, and whether it asks for
/// `commitment_signed` again (it has not received the peer's).
fn expected_next_funding<'a, 'b, 'c>(
	nodes: &Vec<Node<'a, 'b, 'c>>, node: usize, h: &Harness,
) -> Option<(Txid, bool)> {
	let per_peer_lock;
	let mut peer_state_lock;
	let channel = get_channel_ref!(
		&nodes[node],
		&nodes[peer(node)],
		per_peer_lock,
		peer_state_lock,
		h.channel_id
	);
	channel
		.context()
		.interactive_tx_signing_session
		.as_ref()
		.filter(|session| !session.has_received_tx_signatures())
		.map(|session| {
			(session.unsigned_tx().compute_txid(), !session.has_received_commitment_signed())
		})
}

/// The background processor's write, when the `ChannelManager` needs one: count the queued
/// monitor updates, write the `ChannelManager`, then flush that many updates and keep the result
/// as the node's disk.
fn persist<'a, 'b, 'c>(nodes: &Vec<Node<'a, 'b, 'c>>, h: &Harness, node: usize) {
	// As the background processor: nothing is written or flushed unless the `ChannelManager`
	// asks to be written (but a node always has a first write).
	let needs_persistence = nodes[node].node.get_and_clear_needs_persistence();
	if !needs_persistence && h.disks.borrow()[node].is_some() {
		return;
	}
	let chain_monitor = &nodes[node].chain_monitor;
	let count = chain_monitor.chain_monitor.pending_operation_count();
	let manager = nodes[node].node.encode();
	let signed = signed_txids(nodes, node, h);
	chain_monitor.chain_monitor.flush(count, &nodes[node].logger);
	let monitor = get_monitor!(nodes[node], h.channel_id).encode();
	chain_monitor.added_monitors.lock().unwrap().clear();
	h.disks.borrow_mut()[node] = Some(Disk { manager, monitor, signed });
}

/// Half of [`persist`]: the `ChannelManager` is written, and the node dies before the flush. Its
/// disk holds the manager and the monitor as it was.
fn write_manager_only<'a, 'b, 'c>(nodes: &Vec<Node<'a, 'b, 'c>>, h: &Harness, node: usize) {
	let manager = nodes[node].node.encode();
	let signed = signed_txids(nodes, node, h);
	let monitor = get_monitor!(nodes[node], h.channel_id).encode();
	h.disks.borrow_mut()[node] = Some(Disk { manager, monitor, signed });
}

/// Takes `nodes[node]`'s events. A request to sign is kept for [`sign_if_asked`]; a closed
/// channel fails the test.
fn handle_events<'a, 'b, 'c>(nodes: &Vec<Node<'a, 'b, 'c>>, h: &Harness, node: usize) {
	for event in nodes[node].node.get_and_clear_pending_events() {
		match event {
			Event::FundingTransactionReadyForSigning { unsigned_transaction, .. } => {
				h.to_sign.borrow_mut()[node] = Some(unsigned_transaction);
			},
			Event::ChannelClosed { .. }
			| Event::BumpTransaction(_)
			| Event::SpendableOutputs { .. } => {
				panic!("node {node} closed the channel: {event:?}");
			},
			event => h.events.borrow_mut()[node].push(event),
		}
	}
}

/// `nodes[node]` signs the transaction it was asked to sign, if it was and may sign now.
fn sign_if_asked<'a, 'b, 'c>(nodes: &Vec<Node<'a, 'b, 'c>>, h: &Harness, node: usize) -> bool {
	if !h.may_sign.get()[node] {
		return false;
	}
	let unsigned_transaction = match h.to_sign.borrow_mut()[node].take() {
		Some(unsigned_transaction) => unsigned_transaction,
		None => return false,
	};
	let signed = nodes[node].wallet_source.sign_tx(unsigned_transaction).unwrap();
	let peer_id = nodes[peer(node)].node.get_our_node_id();
	nodes[node].node.funding_transaction_signed(&h.channel_id, &peer_id, signed).unwrap();
	true
}

/// Delivers what `nodes[node]` has to send, with whatever it held from before first. With
/// `stop_after_tx_signatures`, what follows its `tx_signatures` is held back. Returns how many
/// messages were delivered.
///
/// Asserts the invariant of the fix: whenever a node sends its initial `commitment_signed` for
/// the round, its disk holds its signatures for the round. No message may be an error or a
/// warning.
fn deliver<'a, 'b, 'c>(
	nodes: &Vec<Node<'a, 'b, 'c>>, h: &Harness, node: usize, stop_after_tx_signatures: bool,
) -> usize {
	let to = peer(node);
	let from_id = nodes[node].node.get_our_node_id();
	let mut msg_events = core::mem::take(&mut h.held.borrow_mut()[node]);
	msg_events.extend(nodes[node].node.get_and_clear_pending_msg_events());
	let mut delivered = 0;
	let mut msg_events = msg_events.into_iter();
	while let Some(msg_event) = msg_events.next() {
		delivered += 1;
		observe_purchase(nodes, h);
		match msg_event {
			MessageSendEvent::UpdateHTLCs { updates, .. } => {
				// Only a payment claimed during the round adds HTLC updates here.
				assert!(updates.update_add_htlcs.is_empty(), "{updates:?}");
				assert!(updates.update_fail_htlcs.is_empty(), "{updates:?}");
				assert!(updates.update_fail_malformed_htlcs.is_empty(), "{updates:?}");
				assert!(updates.update_fee.is_none(), "{updates:?}");
				for fulfill in updates.update_fulfill_htlcs {
					nodes[to].node.handle_update_fulfill_htlc(from_id, fulfill);
				}
				for commitment_signed in updates.commitment_signed.iter() {
					if commitment_signed.funding_txid.is_some()
						&& commitment_signed.funding_txid == h.round_txid.get()
					{
						assert!(
							h.disk_holds_round_signed(node),
							"node {node} sent its commitment_signed for the round with no write \
							 of its signatures: {:?}",
							h.disks.borrow()[node].as_ref().map(|disk| &disk.signed),
						);
						let mut sent = h.commitment_signed_delivered.get();
						sent[node] = true;
						h.commitment_signed_delivered.set(sent);
					}
				}
				nodes[to]
					.node
					.handle_commitment_signed_batch_test(from_id, &updates.commitment_signed);
			},
			MessageSendEvent::SendRevokeAndACK { msg, .. } => {
				nodes[to].node.handle_revoke_and_ack(from_id, &msg);
			},
			MessageSendEvent::SendTxSignatures { msg, .. } => {
				nodes[to].node.handle_tx_signatures(from_id, &msg);
				let mut sent = h.tx_signatures_delivered.get();
				sent[node] = true;
				h.tx_signatures_delivered.set(sent);
				if stop_after_tx_signatures {
					h.held.borrow_mut()[node].extend(msg_events);
					break;
				}
			},
			MessageSendEvent::SendSpliceLocked { msg, .. } => {
				nodes[to].node.handle_splice_locked(from_id, &msg);
			},
			MessageSendEvent::SendTxAbort { msg, .. } => {
				let mut sent = h.tx_aborts_sent.get();
				sent[node] += 1;
				h.tx_aborts_sent.set(sent);
				nodes[to].node.handle_tx_abort(from_id, &msg);
			},
			MessageSendEvent::SendChannelReestablish { msg, .. } => {
				nodes[to].node.handle_channel_reestablish(from_id, &msg);
			},
			MessageSendEvent::SendAnnouncementSignatures { msg, .. } => {
				nodes[to].node.handle_announcement_signatures(from_id, &msg);
			},
			MessageSendEvent::SendChannelReady { msg, .. } => {
				nodes[to].node.handle_channel_ready(from_id, &msg);
			},
			MessageSendEvent::BroadcastChannelAnnouncement { .. }
			| MessageSendEvent::BroadcastChannelUpdate { .. }
			| MessageSendEvent::SendChannelUpdate { .. } => {},
			msg_event => panic!("node {node} sent {msg_event:?}"),
		}
	}
	delivered
}

/// Whether `nodes[node]` has both sent and received `tx_signatures` for the round.
fn exchanged_tx_signatures(h: &Harness, node: usize) -> bool {
	let delivered = h.tx_signatures_delivered.get();
	delivered[node] && delivered[peer(node)]
}

/// Records the seller's purchase of the round while the round is the provider's, being signed or
/// negotiated, so a completed round can be checked to have been sold.
fn observe_purchase<'a, 'b, 'c>(nodes: &Vec<Node<'a, 'b, 'c>>, h: &Harness) {
	let round_txid = match h.round_txid.get() {
		Some(round_txid) => round_txid,
		None => return,
	};
	let channels = nodes[PROVIDER].node.list_channels();
	if channels.len() != 1 {
		return;
	}
	let candidates: Vec<SpliceCandidateStatus> = channels[0]
		.splice_details
		.iter()
		.flat_map(|details| details.candidates.iter())
		.map(|candidate| candidate.status.clone())
		.collect();
	let mut record = None;
	let being_signed = candidates.iter().any(|status| {
		matches!(status, SpliceCandidateStatus::AwaitingSignatures { txid, .. } if *txid == round_txid)
	});
	if being_signed {
		record = blip36_purchase_record(&nodes[PROVIDER], &nodes[WALLET], h.channel_id);
	}
	let negotiated: Vec<Txid> = candidates
		.iter()
		.filter_map(|status| match status {
			SpliceCandidateStatus::Negotiated { txid, .. } => Some(*txid),
			_ => None,
		})
		.collect();
	if !negotiated.is_empty() {
		let records = blip36_candidate_records(&nodes[PROVIDER], &nodes[WALLET], h.channel_id);
		assert_eq!(records.len(), negotiated.len());
		for (txid, candidate_record) in negotiated.iter().zip(records.into_iter()) {
			if *txid == round_txid {
				record = candidate_record;
			}
		}
	}
	if let Some(record) = record {
		assert!(!record.is_buyer());
		h.purchase_on_candidate.set(Some(record.request().payment_details.payment_type()));
	}
}

/// Runs the two nodes as their background processors would, each handling its events, signing
/// when asked and allowed, writing, and delivering what it has, until neither has anything left
/// to do.
fn pump<'a, 'b, 'c>(nodes: &Vec<Node<'a, 'b, 'c>>, h: &Harness) {
	for _ in 0..100 {
		let mut progress = false;
		for node in [PROVIDER, WALLET] {
			handle_events(nodes, h, node);
			progress |= sign_if_asked(nodes, h, node);
			persist(nodes, h, node);
			progress |= deliver(nodes, h, node, false) > 0;
			persist(nodes, h, peer(node));
			observe_purchase(nodes, h);
		}
		if !progress {
			// One more turn to take the completions of the last writes.
			let mut more = false;
			for node in [PROVIDER, WALLET] {
				handle_events(nodes, h, node);
				more |= deliver(nodes, h, node, false) > 0;
			}
			if !more {
				// A node that signs late signs once the reestablish, and all it caused, is done.
				let late = (0..2).find(|&node| !h.may_sign.get()[node]);
				match late {
					Some(node) => h.set_may_sign(node, true),
					None => return,
				}
			}
		}
	}
	panic!("the nodes never went quiet");
}

/// The connection is lost: each node forgets what it had not delivered.
fn disconnect<'a, 'b, 'c>(nodes: &Vec<Node<'a, 'b, 'c>>, h: &Harness) {
	for node in [PROVIDER, WALLET] {
		nodes[node].node.peer_disconnected(nodes[peer(node)].node.get_our_node_id());
		let _ = nodes[node].node.get_and_clear_pending_msg_events();
		h.held.borrow_mut()[node].clear();
	}
}

/// The nodes connect, and each `channel_reestablish` is checked against LDK's rule for
/// `next_funding` before it is held for delivery.
///
/// LDK names the round in `next_funding` whenever its signing session is open and has not
/// received `tx_signatures`, also when it has not sent its own `commitment_signed` (unsigned,
/// or held by this fix). BOLT 2 says the sender includes it only "if it has sent
/// `commitment_signed` for an interactive transaction construction", and otherwise "MUST NOT"
/// (bolt02, `channel_reestablish`). That is upstream's behaviour, not this fix's; it is asserted
/// as it is, and is harmless between LDK nodes: a peer that gets `next_funding` from a node with
/// no `commitment_signed` to resend just has nothing more to send.
fn reconnect<'a, 'b, 'c>(nodes: &Vec<Node<'a, 'b, 'c>>, h: &Harness) {
	connect_nodes(&nodes[PROVIDER], &nodes[WALLET]);
	for node in [PROVIDER, WALLET] {
		let expected = expected_next_funding(nodes, node, h);
		let msg_events = nodes[node].node.get_and_clear_pending_msg_events();
		assert_eq!(msg_events.len(), 1, "{msg_events:?}");
		match &msg_events[0] {
			MessageSendEvent::SendChannelReestablish { msg, .. } => {
				let next_funding = msg.next_funding.as_ref().map(|next_funding| {
					let retransmit = msgs::NextFundingFlag::CommitmentSigned;
					(next_funding.txid, next_funding.should_retransmit(retransmit))
				});
				assert_eq!(next_funding, expected, "node {node}");
				if let Some((txid, _)) = next_funding {
					assert_eq!(Some(txid), h.round_txid.get());
				}
			},
			msg_event => panic!("Unexpected event {msg_event:?}"),
		}
		h.held.borrow_mut()[node].extend(msg_events);
	}
}

/// What the wallet does in a round.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Round {
	/// A purchase of the given payment type, the provider adding a coin of its own; `buyer_first`
	/// if the wallet sends `tx_signatures` first (the provider's coin is larger than the previous
	/// funding output).
	Purchase { payment_type: u8, buyer_first: bool },
	/// A plain splice-in by the wallet, to which the provider adds nothing: it signs at
	/// `tx_complete`.
	PlainSplice,
}

/// Where the killed node, X, is when it dies. Its disk, and what of its own had reached the peer
/// (design §5).
#[derive(Clone, Copy, Debug, PartialEq)]
enum Kill {
	/// Written before `tx_complete` (no round); up to `tx_complete` out.
	K0a,
	/// Written at the signing step, unsigned; up to `tx_complete` out.
	K0b,
	/// As K0b; it signed, its update queued and not written. Nothing new out.
	K1,
	/// The `ChannelManager` written after signing; the flush not done. Nothing new out.
	K2,
	/// Written and flushed; its `commitment_signed` (and `tx_signatures` if it signs first)
	/// reached the peer.
	K3,
	/// `tx_signatures` exchanged and written; its `splice_locked` not delivered.
	K4,
}

/// Whose `commitment_signed` X has when it signs.
#[derive(Clone, Copy, Debug, PartialEq)]
enum PeerCs {
	/// The peer signed first; its `commitment_signed` reached X, which keeps it until it signs.
	Stashed,
	/// X signs first; the peer's arrives after.
	After,
}

/// Who restarts at the kill.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Restart {
	/// X.
	Killed,
	/// The peer only; X keeps running.
	Peer,
	/// Both.
	Both,
	/// No one: the connection is lost and comes back, both nodes running.
	NoOne,
}

/// One cell of the matrix.
#[derive(Clone, Copy, Debug)]
struct KillCell {
	round: Round,
	/// X: [`PROVIDER`] or [`WALLET`].
	killed: usize,
	kill: Kill,
	peer_cs: PeerCs,
	/// After the restart, whether X signs again only once the reestablish, and every message
	/// it caused, has been handled; otherwise it signs before it reconnects.
	resign_after_reestablish: bool,
	restart: Restart,
	/// X does not write from when it signs to when it dies (finding 5: a background processor
	/// may skip writes across several steps).
	x_skips_writes: bool,
	/// At the kill point the connection is lost and comes back first, X writing nothing (finding
	/// 4: a reconnection while X's update is in flight); then `restart` applies.
	reconnect_before_kill: bool,
	/// At K1 (X's initial `commitment_signed` held for its update in flight), the peer, which has
	/// not signed, cancels and sends `tx_abort`; X handles it and then writes (review finding:
	/// the reset drops what X held).
	peer_aborts_during_hold: bool,
}

impl KillCell {
	fn purchase(payment_type: u8, buyer_first: bool, killed: usize, kill: Kill) -> Self {
		KillCell {
			round: Round::Purchase { payment_type, buyer_first },
			killed,
			kill,
			peer_cs: PeerCs::After,
			resign_after_reestablish: false,
			restart: Restart::Killed,
			x_skips_writes: false,
			reconnect_before_kill: false,
			peer_aborts_during_hold: false,
		}
	}

	fn plain(killed: usize, kill: Kill) -> Self {
		KillCell { round: Round::PlainSplice, ..KillCell::purchase(128, false, killed, kill) }
	}
}

/// What a cell ended with.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Outcome {
	/// (i) The round completed: both nodes are on its transaction, locked with no block mined.
	Completed,
	/// (ii) The round was dropped on both sides, cleanly.
	Reset,
}

/// X holds its initial `commitment_signed` for its update in flight when the peer, which has not
/// signed, cancels its contribution and sends `tx_abort`. X echoes it, then writes: the update
/// completes and X sends nothing more for the dropped round.
fn peer_aborts_during_hold<'a, 'b, 'c>(nodes: &Vec<Node<'a, 'b, 'c>>, h: &Harness, x: usize) {
	let y = peer(x);
	assert!(nodes[x].node.get_and_clear_pending_msg_events().is_empty());
	assert!(nodes[x].chain_monitor.chain_monitor.pending_operation_count() > 0);
	handle_events(nodes, h, y);
	h.to_sign.borrow_mut()[y] = None;
	let x_id = nodes[x].node.get_our_node_id();
	nodes[y].node.cancel_funding_contributed(&h.channel_id, &x_id).unwrap();
	assert_eq!(h.tx_aborts_sent.get()[y], 0);
	deliver(nodes, h, y, false);
	assert_eq!(h.tx_aborts_sent.get()[y], 1);
	// X's echo, and nothing else.
	assert_eq!(deliver(nodes, h, x, false), 1);
	assert_eq!(h.tx_aborts_sent.get()[x], 1);
	deliver(nodes, h, y, false);
	// X writes: its update completes, and the restore sends nothing.
	persist(nodes, h, x);
	handle_events(nodes, h, x);
	let msg_events = nodes[x].node.get_and_clear_pending_msg_events();
	assert!(msg_events.is_empty(), "{msg_events:?}");
	assert!(h.to_sign.borrow()[x].is_none());
	assert!(!h.commitment_signed_delivered.get()[x]);
}

/// Drives the nodes from the end of the interactive construction to the cell's kill point.
fn drive_to_kill<'a, 'b, 'c>(nodes: &Vec<Node<'a, 'b, 'c>>, h: &Harness, cell: &KillCell) {
	let (x, y) = (cell.killed, peer(cell.killed));
	let x_signs_at_tx_complete = cell.round == Round::PlainSplice && x == PROVIDER;
	// With `x_skips_writes`, X writes nothing from the moment it signs.
	let x_signed = Cell::new(x_signs_at_tx_complete);
	let persist_x = || {
		if !(cell.x_skips_writes && x_signed.get()) {
			persist(nodes, h, x)
		}
	};
	// K3: X dies at once when its `commitment_signed` has reached the peer, before it writes
	// again.
	let at_k3 = || cell.kill == Kill::K3 && h.commitment_signed_delivered.get()[x];

	// Whatever the construction left to send goes out before anything is written.
	for node in [x, y] {
		deliver(nodes, h, node, false);
	}
	if x_signs_at_tx_complete && cell.peer_aborts_during_hold {
		peer_aborts_during_hold(nodes, h, x);
		return;
	}
	if cell.kill == Kill::K0a || at_k3() {
		return;
	}
	if x_signs_at_tx_complete && cell.kill == Kill::K2 {
		write_manager_only(nodes, h, x);
		return;
	}
	persist(nodes, h, x);
	persist(nodes, h, y);
	if x_signs_at_tx_complete && cell.kill == Kill::K0b {
		return;
	}

	let order = match cell.peer_cs {
		PeerCs::Stashed => [y, x],
		PeerCs::After => [x, y],
	};
	for signer in order {
		handle_events(nodes, h, signer);
		if signer == x && cell.kill == Kill::K0b {
			return;
		}
		if sign_if_asked(nodes, h, signer) && signer == x {
			x_signed.set(true);
		}
		if signer == x && cell.kill == Kill::K1 {
			if cell.peer_aborts_during_hold {
				peer_aborts_during_hold(nodes, h, x);
			}
			return;
		}
		if signer == x && cell.kill == Kill::K2 {
			write_manager_only(nodes, h, x);
			return;
		}
		// Delivered before the write, then after it.
		if signer == x {
			deliver(nodes, h, x, false);
			if at_k3() {
				return;
			}
			persist_x();
			deliver(nodes, h, x, false);
			if at_k3() {
				return;
			}
			persist(nodes, h, y);
		} else {
			deliver(nodes, h, y, false);
			persist(nodes, h, y);
			deliver(nodes, h, y, false);
			persist_x();
		}
	}

	for step in 0..20 {
		if cell.x_skips_writes && cell.kill == Kill::K3 && step == 3 {
			// X's `commitment_signed` waits for a write X never makes: it dies after three
			// rounds of the peer's messages.
			assert!(!h.commitment_signed_delivered.get()[x], "{cell:?}");
			return;
		}
		for node in [x, y] {
			handle_events(nodes, h, node);
			if node == x {
				persist_x();
			} else {
				persist(nodes, h, y);
			}
			deliver(nodes, h, node, node == x && cell.kill == Kill::K4);
			if at_k3() {
				return;
			}
			if node == x {
				persist(nodes, h, y);
			} else {
				persist_x();
			}
			observe_purchase(nodes, h);
			if cell.kill == Kill::K4 && exchanged_tx_signatures(h, x) {
				persist(nodes, h, x);
				return;
			}
		}
	}
	panic!("{cell:?}: the kill point was not reached");
}

/// The peer goes on while X is dead: it handles what it has, signs if asked, and writes. What it
/// sends is lost.
fn peer_goes_on<'a, 'b, 'c>(nodes: &Vec<Node<'a, 'b, 'c>>, h: &Harness, y: usize) {
	for _ in 0..2 {
		handle_events(nodes, h, y);
		sign_if_asked(nodes, h, y);
		persist(nodes, h, y);
	}
	handle_events(nodes, h, y);
}

/// Restarts `nodes[$node]` from its disk, on a deferred chain monitor that flushes only when
/// [`persist`] does. A provider gets its rates again, which are not written.
macro_rules! restart_node {
	($nodes: ident, $h: ident, $node: expr, $rates: expr, $persister: ident, $chain_monitor: ident,
	 $manager: ident) => {
		let disk = $h.disk($node);
		reload_node_deferred!(
			$nodes[$node],
			&disk.manager,
			&[&disk.monitor[..]],
			$persister,
			$chain_monitor,
			$manager
		);
		$nodes[$node].chain_monitor.pause_flush.store(true, Ordering::Release);
		if $node == PROVIDER {
			$nodes[$node].node.set_will_fund_rates(Some($rates));
		}
		$h.to_sign.borrow_mut()[$node] = None;
		$h.held.borrow_mut()[$node].clear();
	};
}

/// Runs one cell: the round up to the kill point, the restart, the reconnection, and the round
/// to its end. Returns how it ended, and whether X's disk held its signatures for the round when
/// it died.
fn run_kill_cell(cell: KillCell) -> (Outcome, bool) {
	println!("kill cell: {cell:?}");
	let payment_type = match cell.round {
		Round::Purchase { payment_type, .. } => Some(payment_type),
		Round::PlainSplice => None,
	};
	let (x, y) = (cell.killed, peer(cell.killed));

	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs_deferred(2, &chanmon_cfgs);
	let (persister_x, persister_y);
	let (chain_monitor_x, chain_monitor_y);
	let reserve = Blip36Reserve::OnePercent;
	let (provider_config, wallet_config) = match cell.round {
		// Production's depths: no confirmation for a splice only the provider adds coins to.
		Round::Purchase { .. } => (blip36_provider_config(reserve), blip36_wallet_config(reserve)),
		// A splice the wallet adds a coin to locks with no confirmation here too.
		Round::PlainSplice => (blip36_config(reserve, 0, 0), blip36_config(reserve, 0, 0)),
	};
	let node_chanmgrs =
		create_node_chanmgrs(2, &node_cfgs, &[Some(provider_config), Some(wallet_config)]);
	let (manager_x, manager_y);
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let provider_id = nodes[PROVIDER].node.get_our_node_id();

	let rate = blip36_funding_rate();
	let rates = blip36_g4a_rates(rate);
	blip36_set_will_fund_rates_to(&nodes[PROVIDER], &nodes[WALLET], rates.clone());
	let channel_id = blip36_open_channel_with_reserve(&nodes, reserve, 40_000_000);
	let prev_funding_txid = blip36_funding_txid(&nodes[WALLET]);
	let h = Harness::new(channel_id);

	let handshake = match cell.round {
		Round::Purchase { payment_type, buyer_first } => {
			let provider_adds = if buyer_first {
				provide_utxo_reserves(&nodes, 1, Amount::from_sat(600_000));
				500_000
			} else {
				50_000
			};
			let request = blip36_g4a_request(payment_type, 50_000, rate, 1);
			blip36_purchase_answered_at(
				&nodes[PROVIDER],
				&nodes[WALLET],
				channel_id,
				Blip36Buyer::FeeOnly,
				request,
				50_000,
				Amount::from_sat(provider_adds),
				blip36_floor_feerate(),
			)
		},
		Round::PlainSplice => blip36_wallet_starts_splice(
			&nodes[PROVIDER],
			&nodes[WALLET],
			channel_id,
			Blip36WalletSplice::In,
			None,
		),
	};
	nodes[WALLET].node.handle_splice_ack(provider_id, &handshake.splice_ack);

	// From here the test is the background processor: nothing is flushed but by `persist`.
	for node in [PROVIDER, WALLET] {
		nodes[node].chain_monitor.pause_flush.store(true, Ordering::Release);
		persist(&nodes, &h, node);
	}
	complete_interactive_funding_negotiation_for_both(
		&nodes[WALLET],
		&nodes[PROVIDER],
		channel_id,
		handshake.wallet_contribution.clone(),
		handshake.provider_contribution.clone(),
		handshake.splice_ack.funding_contribution_satoshis,
		handshake.new_funding_script(),
	);
	let round_txid = nodes[WALLET].node.list_channels()[0]
		.splice_details
		.as_ref()
		.unwrap()
		.candidates
		.iter()
		.find_map(|candidate| match candidate.status {
			SpliceCandidateStatus::AwaitingSignatures { txid, .. } => Some(txid),
			_ => None,
		})
		.unwrap();
	h.round_txid.set(Some(round_txid));

	drive_to_kill(&nodes, &h, &cell);

	if cell.reconnect_before_kill {
		// The connection drops and comes back while X's update is in flight: X must not resend
		// its `commitment_signed` before the update completes.
		let sent_before = h.commitment_signed_delivered.get()[x];
		disconnect(&nodes, &h);
		reconnect(&nodes, &h);
		for _ in 0..3 {
			for node in [x, y] {
				handle_events(&nodes, &h, node);
				deliver(&nodes, &h, node, false);
				if node == y {
					persist(&nodes, &h, y);
				}
			}
		}
		assert_eq!(h.commitment_signed_delivered.get()[x], sent_before, "{cell:?}");
	}

	// Who dies, and whether its disk held its signatures for the round.
	let dead: Vec<usize> = match cell.restart {
		Restart::Killed => vec![x],
		Restart::Peer => vec![y],
		Restart::Both => vec![x, y],
		Restart::NoOne => vec![],
	};
	let signed_on_disk: Vec<bool> =
		dead.iter().map(|&node| h.disk_holds_round_signed(node)).collect();
	let x_signed_on_disk = h.disk_holds_round_signed(x);
	if !dead.is_empty() {
		// The one left alive goes on alone; what it sends is lost.
		if dead.len() == 1 {
			peer_goes_on(&nodes, &h, peer(dead[0]));
		}
		disconnect(&nodes, &h);
		if dead.contains(&x) {
			restart_node!(nodes, h, x, rates.clone(), persister_x, chain_monitor_x, manager_x);
		}
		if dead.contains(&y) {
			restart_node!(nodes, h, y, rates.clone(), persister_y, chain_monitor_y, manager_y);
		}
		// A restarted node replays at startup the updates its `ChannelManager` had in flight,
		// and writes, before it reconnects.
		for node in [PROVIDER, WALLET] {
			handle_events(&nodes, &h, node);
			persist(&nodes, &h, node);
			handle_events(&nodes, &h, node);
		}
		if cell.resign_after_reestablish {
			h.set_may_sign(x, false);
		} else {
			sign_if_asked(&nodes, &h, x);
			persist(&nodes, &h, x);
		}
		reconnect(&nodes, &h);
	}
	pump(&nodes, &h);
	assert!(h.to_sign.borrow().iter().all(|to_sign| to_sign.is_none()), "{cell:?}");

	// How the round ended.
	let fundings = [blip36_funding_txid(&nodes[PROVIDER]), blip36_funding_txid(&nodes[WALLET])];
	let outcome = if fundings == [round_txid, round_txid] {
		Outcome::Completed
	} else {
		assert_eq!(fundings, [prev_funding_txid, prev_funding_txid], "{cell:?}");
		Outcome::Reset
	};
	for node in [PROVIDER, WALLET] {
		let channels = nodes[node].node.list_channels();
		assert_eq!(channels.len(), 1, "{cell:?}");
		assert!(channels[0].splice_details.is_none(), "{cell:?}: {:?}", channels[0]);
		let quiescence = blip36_quiescence(&nodes[node], &nodes[peer(node)], &channel_id);
		assert_eq!(quiescence, ChannelQuiescence::NotQuiescent, "{cell:?}");
		// Nothing was broadcast but the round's transaction: no commitment transaction.
		for tx in nodes[node].tx_broadcaster.txn_broadcast() {
			assert_eq!(outcome, Outcome::Completed, "{cell:?}: {tx:?}");
			assert_eq!(tx.compute_txid(), round_txid, "{cell:?}");
		}
	}
	let events = core::mem::take(&mut *h.events.borrow_mut());
	let failed = |node: usize| {
		events[node].iter().any(|event| matches!(event, Event::SpliceNegotiationFailed { .. }))
	};
	match outcome {
		Outcome::Completed => {
			if let Some(payment_type) = payment_type {
				assert_eq!(h.purchase_on_candidate.get(), Some(payment_type as u64), "{cell:?}");
			}
			for node in [PROVIDER, WALLET] {
				assert!(!failed(node), "{cell:?}: {:?}", events[node]);
				nodes[node].chain_source.remove_watched_by_txid(prev_funding_txid);
			}
		},
		Outcome::Reset => {
			// The `tx_abort` was sent and echoed.
			let tx_aborts = h.tx_aborts_sent.get();
			assert!(tx_aborts[0] > 0 && tx_aborts[1] > 0, "{cell:?}: {tx_aborts:?}");
			// A node that kept the round and added to it reports it failed (the wallet always
			// adds; the provider only in a purchase); a provider that added a coin gets it back.
			for node in [PROVIDER, WALLET] {
				let contributed = node == WALLET || handshake.provider_contribution.is_some();
				if contributed && !dead.contains(&node) {
					assert!(failed(node), "{cell:?}: {:?}", events[node]);
				}
			}
			if failed(PROVIDER) && handshake.provider_contribution.is_some() {
				assert!(
					events[PROVIDER]
						.iter()
						.any(|event| matches!(event, Event::DiscardFunding { .. })),
					"{cell:?}: {:?}",
					events[PROVIDER]
				);
			}
		},
	}
	// A node that died with its signatures for the round written completes it.
	if signed_on_disk.contains(&true) {
		assert_eq!(outcome, Outcome::Completed, "{cell:?}: {dead:?} {signed_on_disk:?}");
	}

	// Payments flow both ways.
	for node in [PROVIDER, WALLET] {
		nodes[node].chain_monitor.pause_flush.store(false, Ordering::Release);
		nodes[node].chain_monitor.added_monitors.lock().unwrap().clear();
	}
	blip36_assert_payments_flow(&nodes[PROVIDER], &nodes[WALLET]);
	(outcome, x_signed_on_disk)
}

// ---------------------------------------------------------------------------------------------
// Commit 1: regression tests for the fix.
// ---------------------------------------------------------------------------------------------

#[test]
fn f9_0_first_signer_with_stashed_commitment_signed_sends_it_before_tx_signatures() {
	// Review finding 1 (no kill). The initiator sends `tx_signatures` first (its inputs total
	// less), and the acceptor signs first in time, so the initiator has the acceptor's
	// `commitment_signed` stashed when it signs. Its own `commitment_signed` then waits for the
	// monitor update of the stashed one, and the restore that completes it must send
	// `commitment_signed` before `tx_signatures`: the other order closes the channel at the
	// acceptor ("Received tx_signatures before initial commitment_signed").
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let (initiator, acceptor) = (&nodes[0], &nodes[1]);
	let initiator_id = initiator.node.get_our_node_id();
	let acceptor_id = acceptor.node.get_our_node_id();
	let channel_id = create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0).2;
	provide_utxo_reserves(&nodes, 3, Amount::from_sat(100_000));

	let contribution =
		initiate_splice_in(initiator, acceptor, channel_id, Amount::from_sat(50_000));
	let acceptor_contribution =
		initiate_splice_in(acceptor, initiator, channel_id, Amount::from_sat(200_000));
	let new_funding_script = complete_splice_handshake(initiator, acceptor);
	complete_interactive_funding_negotiation_for_both(
		initiator,
		acceptor,
		channel_id,
		contribution,
		Some(acceptor_contribution.clone()),
		acceptor_contribution.net_value().to_sat(),
		new_funding_script,
	);

	// The acceptor signs first; its `commitment_signed` reaches the initiator, which has not
	// signed and keeps it.
	blip36_sign_funding_transaction(acceptor);
	check_added_monitors(acceptor, 1);
	let acceptor_commit_sig = get_htlc_update_msgs(acceptor, &initiator_id);
	initiator
		.node
		.handle_commitment_signed_batch_test(acceptor_id, &acceptor_commit_sig.commitment_signed);
	check_added_monitors(initiator, 0);
	assert!(initiator.node.get_and_clear_pending_msg_events().is_empty());

	// The initiator signs: the stashed `commitment_signed` is processed, and its monitor update
	// is the one the initiator's own waits for. It completes at once, and the restore sends
	// `commitment_signed`, then `tx_signatures`.
	let signing_event = get_event!(initiator, Event::FundingTransactionReadyForSigning);
	if let Event::FundingTransactionReadyForSigning { unsigned_transaction, .. } = signing_event {
		let signed = initiator.wallet_source.sign_tx(unsigned_transaction).unwrap();
		initiator.node.funding_transaction_signed(&channel_id, &acceptor_id, signed).unwrap();
	}
	check_added_monitors(initiator, 1);
	expect_splice_commitments_signed_event(initiator, &acceptor_id);
	let msg_events = initiator.node.get_and_clear_pending_msg_events();
	assert_eq!(msg_events.len(), 2, "{msg_events:?}");
	let initiator_commit_sig = match &msg_events[0] {
		MessageSendEvent::UpdateHTLCs { updates, .. } => updates.commitment_signed.clone(),
		msg_event => panic!("commitment_signed must go first: {msg_event:?}"),
	};
	let initiator_tx_signatures = match &msg_events[1] {
		MessageSendEvent::SendTxSignatures { msg, .. } => msg.clone(),
		msg_event => panic!("Unexpected event {msg_event:?}"),
	};

	// Delivered in that order, the acceptor keeps the channel and completes the exchange.
	acceptor.node.handle_commitment_signed_batch_test(initiator_id, &initiator_commit_sig);
	check_added_monitors(acceptor, 1);
	expect_splice_commitments_signed_event(acceptor, &initiator_id);
	acceptor.node.handle_tx_signatures(initiator_id, &initiator_tx_signatures);
	let acceptor_tx_signatures =
		get_event_msg!(acceptor, MessageSendEvent::SendTxSignatures, initiator_id);
	initiator.node.handle_tx_signatures(acceptor_id, &acceptor_tx_signatures);
	expect_splice_pending_event(initiator, &acceptor_id);
	expect_splice_pending_event(acceptor, &initiator_id);
	let initiator_txn = initiator.tx_broadcaster.txn_broadcast();
	assert_eq!(initiator_txn.len(), 1);
	assert_eq!(initiator_txn, acceptor.tx_broadcaster.txn_broadcast());
	for node in [initiator, acceptor] {
		assert_eq!(node.node.list_channels().len(), 1);
	}
}

#[test]
fn f9_0_zero_step_update_through_deferred_queue_persister_and_startup_replay() {
	// The update with no steps a splice's initial `commitment_signed` waits for, when the node
	// signs with nothing of the peer's (design §2, "not run yet"):
	// - it is queued by a deferred `ChainMonitor`, with no steps and the next update id;
	// - `MonitorUpdatingPersister` writes it, as an update of its own, and reads the monitor back
	//   at that update id;
	// - a node killed after writing its `ChannelManager` and before the flush replays it at
	//   startup (onto the monitor `MonitorUpdatingPersister` had before), queued again with no
	//   steps; the replayed update is written by the restarted node's `TestPersister`;
	// - the splice then completes, with no close.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let kv_store = TestStore::new(false);
	let mup = MonitorUpdatingPersister::new(
		&kv_store,
		&chanmon_cfgs[0].logger,
		1000,
		&chanmon_cfgs[0].keys_manager,
		&chanmon_cfgs[0].keys_manager,
		&chanmon_cfgs[0].tx_broadcaster,
		&chanmon_cfgs[0].fee_estimator,
	);
	let mut node_cfgs = create_node_cfgs_deferred(2, &chanmon_cfgs);
	node_cfgs[0].chain_monitor = crate::util::test_utils::TestChainMonitor::new_deferred(
		Some(&chanmon_cfgs[0].chain_source),
		&chanmon_cfgs[0].tx_broadcaster,
		&chanmon_cfgs[0].logger,
		&chanmon_cfgs[0].fee_estimator,
		&mup,
		&chanmon_cfgs[0].keys_manager,
	);
	let (persister_0, chain_monitor_0);
	let config = blip36_config(Blip36Reserve::OnePercent, 0, 0);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let manager_0;
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_id_1 = nodes[1].node.get_our_node_id();
	let channel_id =
		create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 40_000_000).2;
	let prev_funding_txid = blip36_funding_txid(&nodes[0]);
	provide_utxo_reserves(&nodes, 2, Amount::from_sat(60_000));
	let h = Harness::new(channel_id);

	// Node 0 splices in; node 1 adds nothing.
	let contribution =
		initiate_splice_in(&nodes[0], &nodes[1], channel_id, Amount::from_sat(20_000));
	let new_funding_script = complete_splice_handshake(&nodes[0], &nodes[1]);
	for node in [0, 1] {
		nodes[node].chain_monitor.pause_flush.store(true, Ordering::Release);
		persist(&nodes, &h, node);
	}
	complete_interactive_funding_negotiation(
		&nodes[0],
		&nodes[1],
		channel_id,
		contribution,
		new_funding_script,
	);
	let round_txid = blip36_being_signed_txid(&nodes[0]);
	h.round_txid.set(Some(round_txid));

	let latest_update = |nodes: &Vec<Node>, node: usize| -> ChannelMonitorUpdate {
		nodes[node].chain_monitor.monitor_updates.lock().unwrap()[&channel_id]
			.last()
			.unwrap()
			.clone()
	};
	// Node 1 signed at `tx_complete`: its update is queued, with no steps.
	assert_eq!(nodes[1].chain_monitor.chain_monitor.pending_operation_count(), 1);
	assert!(latest_update(&nodes, 1).updates.is_empty());
	assert!(nodes[1].node.get_and_clear_pending_msg_events().is_empty());

	// Node 0 signs.
	let monitor_id_before = get_monitor!(nodes[0], channel_id).get_latest_update_id();
	handle_events(&nodes, &h, 0);
	assert!(sign_if_asked(&nodes, &h, 0));
	assert_eq!(nodes[0].chain_monitor.chain_monitor.pending_operation_count(), 1);
	let barrier = latest_update(&nodes, 0);
	assert!(barrier.updates.is_empty());
	assert_eq!(barrier.update_id, monitor_id_before + 1);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());

	// Node 0 writes its `ChannelManager`, with the update in flight, and what the persister has
	// is kept: the disk of a node killed before the flush.
	write_manager_only(&nodes, &h, 0);
	let read_monitor = |expected_update_id: u64| {
		let mut monitors = mup.read_all_channel_monitors_with_updates().unwrap();
		assert_eq!(monitors.len(), 1);
		let (_, monitor) = monitors.remove(0);
		assert_eq!(monitor.get_latest_update_id(), expected_update_id);
		monitor.encode()
	};
	let monitor_before_flush = read_monitor(monitor_id_before);
	h.disks.borrow_mut()[0].as_mut().unwrap().monitor = monitor_before_flush;
	let disk_before_flush = h.disk(0);

	// The flush: the persister writes the update with no steps as an update of its own, and
	// reads the monitor back at its id.
	nodes[0].chain_monitor.chain_monitor.flush(1, &nodes[0].logger);
	let monitor_name = get_monitor!(nodes[0], channel_id).persistence_key();
	let updates_written = crate::util::persist::KVStoreSync::list(
		&kv_store,
		crate::util::persist::CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE,
		&monitor_name.to_string(),
	)
	.unwrap();
	assert!(updates_written.contains(&barrier.update_id.to_string()), "{updates_written:?}");
	read_monitor(barrier.update_id);
	assert_eq!(get_monitor!(nodes[0], channel_id).get_latest_update_id(), barrier.update_id);

	// Node 0 dies before its `ChannelManager` takes the completion, and restarts from the disk
	// of before the flush: the update is replayed at startup, queued with no steps.
	nodes[1].node.peer_disconnected(nodes[0].node.get_our_node_id());
	let _ = nodes[1].node.get_and_clear_pending_msg_events();
	h.disks.borrow_mut()[0] = Some(disk_before_flush);
	nodes[0].chain_monitor.added_monitors.lock().unwrap().clear();
	restart_node!(
		nodes,
		h,
		0,
		blip36_g4a_rates(blip36_funding_rate()),
		persister_0,
		chain_monitor_0,
		manager_0
	);
	handle_events(&nodes, &h, 0);
	assert_eq!(nodes[0].chain_monitor.chain_monitor.pending_operation_count(), 1);
	let replayed = latest_update(&nodes, 0);
	assert!(replayed.updates.is_empty());
	assert_eq!(replayed.update_id, barrier.update_id);
	persist(&nodes, &h, 0);
	assert_eq!(get_monitor!(nodes[0], channel_id).get_latest_update_id(), barrier.update_id);
	assert!(h.disk_holds_round_signed(0));

	// The splice completes, with no close.
	persist(&nodes, &h, 1);
	reconnect(&nodes, &h);
	pump(&nodes, &h);
	for node in [0, 1] {
		assert_eq!(blip36_funding_txid(&nodes[node]), round_txid);
		nodes[node].chain_source.remove_watched_by_txid(prev_funding_txid);
		nodes[node].chain_monitor.pause_flush.store(false, Ordering::Release);
		let _ = nodes[node].tx_broadcaster.txn_broadcast();
	}
	let _ = node_id_1;
	h.events.borrow_mut().iter_mut().for_each(Vec::clear);
	blip36_assert_payments_flow(&nodes[0], &nodes[1]);
}

/// The txid of the round `node` is asked to sign or has signed and not exchanged.
fn blip36_being_signed_txid<'a, 'b, 'c>(node: &Node<'a, 'b, 'c>) -> Txid {
	node.node.list_channels()[0]
		.splice_details
		.as_ref()
		.unwrap()
		.candidates
		.iter()
		.find_map(|candidate| match candidate.status {
			SpliceCandidateStatus::AwaitingSignatures { txid, .. } => Some(txid),
			_ => None,
		})
		.unwrap()
}

#[test]
fn f9_0_probe_killed_after_its_commitment_signed_left_and_peer_signed_first() {
	// The review's probe (F9-0 note §9, finding 1). The provider sends `tx_signatures` first (it
	// adds a small coin). The wallet's `commitment_signed` reaches it, it answers with its
	// `commitment_signed` and `tx_signatures`, and the wallet dies at once, before it writes
	// again; what the provider sent is lost. The wallet restarts from its last write and
	// reconnects before it signs again.
	//
	// Before the fix the wallet's `commitment_signed` left with no write of its signatures, so it
	// came back unsigned:
	// - if it signed first, it asked for the provider's `commitment_signed` again, got it with
	//   `tx_signatures`, and closed the channel ("Received tx_signatures before initial
	//   commitment_signed");
	// - if the provider signed first (its `commitment_signed` written by the wallet), the wallet
	//   signed again after the reestablish and sent a second `commitment_signed`, which the
	//   provider refused ("Got commitment_signed message while quiescent").
	// With the fix the message leaves only after that write, and the splice completes.
	for peer_cs in [PeerCs::After, PeerCs::Stashed] {
		let mut cell = KillCell::purchase(128, false, WALLET, Kill::K3);
		cell.peer_cs = peer_cs;
		cell.resign_after_reestablish = true;
		let (outcome, signed_on_disk) = run_kill_cell(cell);
		assert!(signed_on_disk, "{cell:?}");
		assert_eq!(outcome, Outcome::Completed, "{cell:?}");
	}
}

#[test]
fn f9_0_no_contribution_acceptor_killed_after_tx_complete_with_no_round_written() {
	// P7 (F9-0 note §3, §9 finding 2). The provider adds nothing to a plain splice: it signs at
	// `tx_complete`. It dies with nothing of the round written. Before the fix its
	// `commitment_signed` had left at `tx_complete`, the wallet processed it, and the
	// provider's `tx_abort` at the reconnection (it knows no round) closed the channel at the
	// wallet. With the fix the message waits for the write, never made: the wallet has nothing
	// of the provider's, and the round is reset with no close.
	let cell = KillCell {
		round: Round::PlainSplice,
		killed: PROVIDER,
		kill: Kill::K0a,
		peer_cs: PeerCs::After,
		resign_after_reestablish: false,
		restart: Restart::Killed,
		x_skips_writes: false,
		reconnect_before_kill: false,
		peer_aborts_during_hold: false,
	};
	let (outcome, signed_on_disk) = run_kill_cell(cell);
	assert!(!signed_on_disk);
	assert_eq!(outcome, Outcome::Reset);
}

#[test]
fn f9_0_killed_after_its_commitment_signed_left_still_refuses_the_same_transaction() {
	// Upstream #5803 under this fix (R2, the move to v0.3-rc5): a node that sent its initial
	// `commitment_signed` for a splice before any monitor update tracked it tracks the
	// transaction, and refuses to negotiate it again. Upstream tracks it when it builds the
	// message, which this fix does only once the update it waits for has completed: after the
	// write that update waits for. So the node must track it when it sets up that update, or a
	// node killed after its `commitment_signed` left, and before it wrote again, would come back
	// with the round signed and the transaction untracked.
	//
	// Node 0, X, adds nothing to node 1's splice-in: it signs at `tx_complete`. X writes, its
	// update completes and its `commitment_signed` leaves, and X dies before it writes again. It
	// restarts from that write. Node 1 plays the counterparty #5803 guards against: it keeps X's
	// signature, says at the reestablish that it has X's `commitment_signed` (so X doesn't send
	// it again, nor track the transaction then), aborts the round, and negotiates the same
	// transaction again. X refuses it.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs_deferred(2, &chanmon_cfgs);
	let (persister_0, chain_monitor_0);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let manager_0;
	let mut nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_id_0 = nodes[0].node.get_our_node_id();
	let node_id_1 = nodes[1].node.get_our_node_id();
	let channel_id = create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 1_000_000, 0).2;
	provide_utxo_reserves(&nodes, 2, Amount::from_sat(200_000));
	let h = Harness::new(channel_id);

	// From here X is run as its background processor would run it: nothing is flushed but by
	// `persist`.
	nodes[0].chain_monitor.pause_flush.store(true, Ordering::Release);
	persist(&nodes, &h, 0);
	let (_, splice_init, construction_msgs) = negotiate_recorded_splice_in(
		&nodes[1],
		&nodes[0],
		channel_id,
		Amount::from_sat(100_000),
		FeeRate::from_sat_per_kwu(1000),
	);
	let _ = get_event!(nodes[1], Event::FundingTransactionReadyForSigning);
	// X signed at `tx_complete`, and its `commitment_signed` waits for its update.
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	assert_eq!(nodes[0].chain_monitor.chain_monitor.pending_operation_count(), 1);

	// X writes, the update completes, and its `commitment_signed` leaves: node 1 keeps it.
	persist(&nodes, &h, 0);
	let commitment_signed = get_htlc_update_msgs(&nodes[0], &node_id_1).commitment_signed;
	assert_eq!(commitment_signed.len(), 1);

	// X dies before it writes again, and restarts from that write.
	nodes[1].node.peer_disconnected(node_id_0);
	let _ = nodes[1].node.get_and_clear_pending_msg_events();
	nodes[0].chain_monitor.added_monitors.lock().unwrap().clear();
	restart_node!(
		nodes,
		h,
		0,
		blip36_g4a_rates(blip36_funding_rate()),
		persister_0,
		chain_monitor_0,
		manager_0
	);
	let _ = nodes[0].node.get_and_clear_pending_events();
	assert_eq!(nodes[0].chain_monitor.chain_monitor.pending_operation_count(), 0);
	// From here X's updates complete as they come: only the restart is under test.
	nodes[0].chain_monitor.pause_flush.store(false, Ordering::Release);

	// The reestablish. Node 1 names the round and asks for nothing again: it has X's
	// `commitment_signed`. X does not send it again.
	connect_nodes(&nodes[0], &nodes[1]);
	let _ = get_chan_reestablish_msgs!(nodes[0], nodes[1]);
	let mut reestablish_1 = get_chan_reestablish_msgs!(nodes[1], nodes[0]);
	assert_eq!(reestablish_1.len(), 1);
	let next_funding = reestablish_1[0].next_funding.as_mut().expect("node 1 names the round");
	next_funding.retransmit_flags = 0;
	nodes[0].node.handle_channel_reestablish(node_id_1, &reestablish_1[0]);
	for msg_event in nodes[0].node.get_and_clear_pending_msg_events() {
		if let MessageSendEvent::UpdateHTLCs { updates, .. } = &msg_event {
			assert!(updates.commitment_signed.is_empty(), "{msg_event:?}");
		}
	}

	// Node 1 aborts the round, holding X's signature for it.
	let tx_abort = msgs::TxAbort { channel_id, data: b"abandoned".to_vec() };
	nodes[0].node.handle_tx_abort(node_id_1, &tx_abort);
	let _ = get_event_msg!(nodes[0], MessageSendEvent::SendTxAbort, node_id_1);
	let _ = nodes[0].node.get_and_clear_pending_events();

	// Node 1 negotiates the same transaction again: X refuses it, and signs nothing.
	replay_recorded_splice(&nodes[0], node_id_1, &splice_init, &construction_msgs);
	let tx_abort_reject = get_event_msg!(nodes[0], MessageSendEvent::SendTxAbort, node_id_1);
	assert_eq!(
		tx_abort_data(&tx_abort_reject),
		"Negotiated transaction was already signed for in an abandoned negotiation",
	);
	assert_eq!(nodes[0].chain_monitor.chain_monitor.pending_operation_count(), 0);
	nodes[0].node.handle_tx_abort(node_id_1, &tx_abort);
	assert!(nodes[0].node.get_and_clear_pending_msg_events().is_empty());
	let _ = nodes[0].node.get_and_clear_pending_events();
	nodes[0].chain_monitor.added_monitors.lock().unwrap().clear();
	let _ = nodes[1].node.get_and_clear_pending_msg_events();
	let _ = nodes[1].node.get_and_clear_pending_events();
	let _ = commitment_signed;
}

// ---------------------------------------------------------------------------------------------
// The kill matrix (design §5, amended by §8).
// ---------------------------------------------------------------------------------------------

const ALL_KILLS: [Kill; 6] = [Kill::K0a, Kill::K0b, Kill::K1, Kill::K2, Kill::K3, Kill::K4];

/// Runs the cells, printing how each ended, and returns their outcomes.
fn run_kill_cells(cells: Vec<KillCell>) -> Vec<(KillCell, Outcome)> {
	cells
		.into_iter()
		.map(|cell| {
			let (outcome, signed_on_disk) = run_kill_cell(cell);
			println!(
				"kill cell outcome: {outcome:?} (X signed on disk: {signed_on_disk}): {cell:?}"
			);
			(cell, outcome)
		})
		.collect()
}

/// Every purchase cell where `killed` is X: both orders of `tx_signatures`, both payment types,
/// each kill point, the peer's `commitment_signed` stashed or arriving after (where X has not
/// signed at the kill it makes no difference before K0b), and X signing again before or after
/// the reestablish where it may come back unsigned (K0a to K2).
fn do_kill_matrix_purchase(killed: usize) {
	let mut cells = Vec::new();
	for buyer_first in [true, false] {
		for payment_type in [128, 130] {
			for kill in ALL_KILLS {
				let peer_cs_values: &[PeerCs] = match kill {
					Kill::K0a => &[PeerCs::After],
					_ => &[PeerCs::After, PeerCs::Stashed],
				};
				let resign_values: &[bool] = match kill {
					Kill::K0a | Kill::K0b | Kill::K1 | Kill::K2 => &[false, true],
					Kill::K3 | Kill::K4 => &[false],
				};
				for &peer_cs in peer_cs_values {
					for &resign_after_reestablish in resign_values {
						let mut cell = KillCell::purchase(payment_type, buyer_first, killed, kill);
						cell.peer_cs = peer_cs;
						cell.resign_after_reestablish = resign_after_reestablish;
						cells.push(cell);
					}
				}
			}
		}
	}
	let outcomes = run_kill_cells(cells);
	for (cell, outcome) in outcomes {
		// From K2 on X's disk holds its signatures (checked in `run_kill_cell`), so the round
		// completes; before, it may be reset or completed, by when X signs again.
		if matches!(cell.kill, Kill::K2 | Kill::K3 | Kill::K4) {
			assert_eq!(outcome, Outcome::Completed, "{cell:?}");
		}
	}
}

#[test]
fn f9_0_kill_matrix_buyer_killed() {
	do_kill_matrix_purchase(WALLET);
}

#[test]
fn f9_0_kill_matrix_seller_killed() {
	do_kill_matrix_purchase(PROVIDER);
}

#[test]
fn f9_0_kill_matrix_plain_splice() {
	// Finding 2: the provider adds nothing to the wallet's splice and signs at `tx_complete`,
	// with nothing to wait for but its own write. For it there is no unsigned round: K0a is its
	// update in flight with nothing written, K0b and K1 are the round written with its
	// `commitment_signed` not yet out. The wallet, which signs alone, is killed too.
	let mut cells = Vec::new();
	for kill in ALL_KILLS {
		cells.push(KillCell::plain(PROVIDER, kill));
		for peer_cs in [PeerCs::After, PeerCs::Stashed] {
			for resign_after_reestablish in [false, true] {
				let mut cell = KillCell::plain(WALLET, kill);
				cell.peer_cs = peer_cs;
				cell.resign_after_reestablish = resign_after_reestablish;
				cells.push(cell);
			}
		}
	}
	run_kill_cells(cells);
}

#[test]
fn f9_0_kill_matrix_peer_and_both_restart() {
	// Finding 6d: at K1 (X's update in flight) and K3 (X's `commitment_signed` out), the peer
	// restarts instead, or both do.
	let mut cells = Vec::new();
	for restart in [Restart::Peer, Restart::Both] {
		for kill in [Kill::K1, Kill::K3] {
			for killed in [PROVIDER, WALLET] {
				for buyer_first in [true, false] {
					for peer_cs in [PeerCs::After, PeerCs::Stashed] {
						let mut cell = KillCell::purchase(128, buyer_first, killed, kill);
						cell.peer_cs = peer_cs;
						cell.restart = restart;
						cells.push(cell);
					}
				}
				let mut cell = KillCell::plain(killed, kill);
				cell.restart = restart;
				cells.push(cell);
			}
		}
	}
	run_kill_cells(cells);
}

#[test]
fn f9_0_kill_matrix_reconnect_while_update_in_flight() {
	// Finding 4: X has signed and its update is in flight, unwritten, when the connection drops
	// and comes back. The reestablish must not send X's `commitment_signed`; then either X
	// writes and the round completes, or X dies before it writes.
	let mut cells = Vec::new();
	for restart in [Restart::NoOne, Restart::Killed] {
		for killed in [PROVIDER, WALLET] {
			for buyer_first in [true, false] {
				for peer_cs in [PeerCs::After, PeerCs::Stashed] {
					let mut cell = KillCell::purchase(128, buyer_first, killed, Kill::K1);
					cell.peer_cs = peer_cs;
					cell.restart = restart;
					cell.reconnect_before_kill = true;
					cells.push(cell);
				}
			}
		}
		// The provider adding nothing has its update in flight from `tx_complete`.
		let mut cell = KillCell::plain(PROVIDER, Kill::K0a);
		cell.restart = restart;
		cell.reconnect_before_kill = true;
		cells.push(cell);
	}
	for (cell, outcome) in run_kill_cells(cells) {
		if cell.restart == Restart::NoOne {
			assert_eq!(outcome, Outcome::Completed, "{cell:?}");
		}
	}
}

#[test]
fn f9_0_kill_matrix_skipped_writes() {
	// Finding 5: a background processor may not write between steps. X signs and then writes
	// nothing while three rounds of the peer's messages are handled; its `commitment_signed`
	// waits all that time, and X dies.
	let mut cells = Vec::new();
	for killed in [PROVIDER, WALLET] {
		for buyer_first in [true, false] {
			for peer_cs in [PeerCs::After, PeerCs::Stashed] {
				let mut cell = KillCell::purchase(128, buyer_first, killed, Kill::K3);
				cell.peer_cs = peer_cs;
				cell.x_skips_writes = true;
				cells.push(cell);
			}
		}
	}
	let mut cell = KillCell::plain(WALLET, Kill::K3);
	cell.x_skips_writes = true;
	cells.push(cell);
	run_kill_cells(cells);
}

#[test]
fn f9_0_blocked_monitor_update_holds_quiescence() {
	// Finding 7, first half: a monitor update blocked (here until a `PaymentSent` event is
	// handled) keeps the channel's monitor update in progress, so the node does not answer
	// `stfu` and no splice reaches its signing step behind it. The splice goes on once the event
	// is handled. A splice's update can't itself be put behind a blocked one: updates are only
	// blocked when a `revoke_and_ack` is handled, and none is while the channel is quiescent.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	// The acceptor, adding nothing, pays the initiator.
	let (acceptor, initiator) = (&nodes[0], &nodes[1]);
	let acceptor_id = acceptor.node.get_our_node_id();
	let initiator_id = initiator.node.get_our_node_id();
	let channel_id = create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0).2;

	let (preimage, payment_hash, ..) = route_payment(acceptor, &[initiator], 1_000_000);
	initiator.node.claim_funds(preimage);
	check_added_monitors(initiator, 1);
	expect_payment_claimed!(initiator, payment_hash, 1_000_000);
	let mut fulfill = get_htlc_update_msgs(initiator, &acceptor_id);
	acceptor.node.handle_update_fulfill_htlc(initiator_id, fulfill.update_fulfill_htlcs.remove(0));
	do_commitment_signed_dance(acceptor, initiator, &fulfill.commitment_signed, false, false);
	let blocked = || {
		let per_peer_lock;
		let mut peer_state_lock;
		let channel =
			get_channel_ref!(acceptor, initiator, per_peer_lock, peer_state_lock, channel_id);
		channel.as_funded().unwrap().blocked_monitor_updates_pending()
	};
	assert_eq!(blocked(), 1);

	provide_utxo_reserves(&nodes, 2, Amount::from_sat(60_000));
	let contribution =
		initiate_splice_in(initiator, acceptor, channel_id, Amount::from_sat(20_000));
	let stfu = get_event_msg!(initiator, MessageSendEvent::SendStfu, acceptor_id);
	acceptor.node.handle_stfu(initiator_id, &stfu);
	assert!(acceptor.node.get_and_clear_pending_msg_events().is_empty());

	// The event is handled: the blocked update is released, the acceptor answers `stfu`, and
	// the splice goes on with no close.
	// (`expect_payment_sent` checks the released update.)
	expect_payment_sent(acceptor, preimage, None, true, true);
	assert_eq!(blocked(), 0);
	let stfu = get_event_msg!(acceptor, MessageSendEvent::SendStfu, initiator_id);
	initiator.node.handle_stfu(acceptor_id, &stfu);
	let splice_init = get_event_msg!(initiator, MessageSendEvent::SendSpliceInit, acceptor_id);
	acceptor.node.handle_splice_init(initiator_id, &splice_init);
	let splice_ack = get_event_msg!(acceptor, MessageSendEvent::SendSpliceAck, initiator_id);
	initiator.node.handle_splice_ack(acceptor_id, &splice_ack);
	let new_funding_script = chan_utils::make_funding_redeemscript(
		&splice_init.funding_pubkey,
		&splice_ack.funding_pubkey,
	)
	.to_p2wsh();
	complete_interactive_funding_negotiation(
		initiator,
		acceptor,
		channel_id,
		contribution,
		new_funding_script,
	);
	let (splice_tx, _) =
		sign_interactive_funding_tx(SignInteractiveFundingTxArgs::new(initiator, acceptor));
	assert!(splice_tx.input.len() > 1);
	for node in [acceptor, initiator] {
		assert_eq!(node.node.list_channels().len(), 1);
	}
	expect_splice_pending_event(initiator, &acceptor_id);
	send_payment(acceptor, &[initiator], 1_000_000);
	send_payment(initiator, &[acceptor], 1_000_000);
}

#[test]
fn f9_0_commitment_signed_waits_behind_an_unrelated_update_in_flight() {
	// Finding 7, second half: an update made after ours, here the preimage of a payment the
	// provider claims while the round is being signed, is in flight when ours completes. The
	// channel resumes only when every update has completed, so our `commitment_signed` waits for
	// it too, then goes out, the round completes, and the payment is claimed.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs_deferred(2, &chanmon_cfgs);
	let reserve = Blip36Reserve::OnePercent;
	let config = blip36_config(reserve, 0, 0);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let provider_id = nodes[PROVIDER].node.get_our_node_id();
	let channel_id = blip36_open_channel_with_reserve(&nodes, reserve, 40_000_000);
	let prev_funding_txid = blip36_funding_txid(&nodes[WALLET]);
	let h = Harness::new(channel_id);
	let (preimage, payment_hash, ..) =
		route_payment(&nodes[WALLET], &[&nodes[PROVIDER]], 1_000_000);

	let handshake = blip36_wallet_starts_splice(
		&nodes[PROVIDER],
		&nodes[WALLET],
		channel_id,
		Blip36WalletSplice::In,
		None,
	);
	nodes[WALLET].node.handle_splice_ack(provider_id, &handshake.splice_ack);
	for node in [PROVIDER, WALLET] {
		nodes[node].chain_monitor.pause_flush.store(true, Ordering::Release);
		persist(&nodes, &h, node);
	}
	complete_interactive_funding_negotiation_for_both(
		&nodes[WALLET],
		&nodes[PROVIDER],
		channel_id,
		handshake.wallet_contribution.clone(),
		None,
		handshake.splice_ack.funding_contribution_satoshis,
		handshake.new_funding_script(),
	);
	h.round_txid.set(Some(blip36_being_signed_txid(&nodes[WALLET])));

	// The provider signed at `tx_complete`; it claims the payment, whose preimage update queues
	// behind its own.
	let provider_chain_monitor = &nodes[PROVIDER].chain_monitor.chain_monitor;
	assert_eq!(provider_chain_monitor.pending_operation_count(), 1);
	nodes[PROVIDER].node.claim_funds(preimage);
	assert_eq!(provider_chain_monitor.pending_operation_count(), 2);

	// Its own update is written and completes; the preimage's is not. Nothing goes out.
	write_manager_only(&nodes, &h, PROVIDER);
	provider_chain_monitor.flush(1, &nodes[PROVIDER].logger);
	handle_events(&nodes, &h, PROVIDER);
	assert!(nodes[PROVIDER].node.get_and_clear_pending_msg_events().is_empty());

	// The preimage's completes: the round's `commitment_signed` goes out, and the round
	// completes.
	persist(&nodes, &h, PROVIDER);
	assert_eq!(deliver(&nodes, &h, PROVIDER, false), 1);
	assert!(h.commitment_signed_delivered.get()[PROVIDER]);
	pump(&nodes, &h);
	for node in [PROVIDER, WALLET] {
		assert_eq!(blip36_funding_txid(&nodes[node]), h.round_txid.get().unwrap());
		nodes[node].chain_source.remove_watched_by_txid(prev_funding_txid);
		nodes[node].chain_monitor.pause_flush.store(false, Ordering::Release);
		let _ = nodes[node].tx_broadcaster.txn_broadcast();
	}
	let events = core::mem::take(&mut *h.events.borrow_mut());
	assert!(events[PROVIDER].iter().any(|event| matches!(
		event,
		Event::PaymentClaimed { payment_hash: claimed, .. } if *claimed == payment_hash
	)));
	assert!(events[WALLET].iter().any(|event| matches!(
		event,
		Event::PaymentSent { payment_hash: sent, .. } if *sent == payment_hash
	)));
	blip36_assert_payments_flow(&nodes[PROVIDER], &nodes[WALLET]);
}

#[test]
fn f9_0_peer_tx_abort_while_commitment_signed_held() {
	// Review of F9-0, finding 1: the provider adds nothing to the wallet's splice, so it signs at
	// `tx_complete` and holds its `commitment_signed` for an update not yet written. The wallet
	// cancels before signing and sends `tx_abort`. The provider drops the round, and with it
	// what it held: when its update completes it sends nothing, and the channel goes on with no
	// close and a payment each way.
	let mut cell = KillCell::plain(PROVIDER, Kill::K0a);
	cell.peer_aborts_during_hold = true;
	cell.restart = Restart::NoOne;
	let (outcome, _) = run_kill_cell(cell);
	assert_eq!(outcome, Outcome::Reset);
}

#[test]
fn f9_0_kill_matrix_peer_aborts_during_hold() {
	// Review of F9-0, finding 1, as matrix cells: X, the buyer or the seller, has signed first
	// and holds its `commitment_signed` for its update in flight when the peer cancels; X then
	// keeps running, or dies after its write.
	let mut cells = Vec::new();
	for restart in [Restart::NoOne, Restart::Killed] {
		for killed in [PROVIDER, WALLET] {
			for buyer_first in [true, false] {
				for payment_type in [128, 130] {
					let mut cell = KillCell::purchase(payment_type, buyer_first, killed, Kill::K1);
					cell.peer_aborts_during_hold = true;
					cell.restart = restart;
					cells.push(cell);
				}
			}
		}
		// The provider adding nothing holds from `tx_complete`; the wallet cancels.
		let mut cell = KillCell::plain(PROVIDER, Kill::K0a);
		cell.peer_aborts_during_hold = true;
		cell.restart = restart;
		cells.push(cell);
	}
	for (cell, outcome) in run_kill_cells(cells) {
		assert_eq!(outcome, Outcome::Reset, "{cell:?}");
	}
}

#[test]
fn f9_0_sent_commitment_signed_resent_behind_an_unrelated_update() {
	// Review of F9-0, finding 4: the provider, adding nothing, has sent its `commitment_signed`
	// and `tx_signatures` (its update completed, its signatures written), and both were lost.
	// At the reconnection an unrelated update (the preimage of a payment it claims) is in
	// flight. The wallet asks for the provider's `commitment_signed` again: the provider resends
	// it at once, as nothing of the round is held for that update. Its `tx_signatures` are held
	// by LDK's own rule while any update is in progress and are not resent when that update
	// completes (upstream's behaviour), so the round completes at the next reconnection.
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs_deferred(2, &chanmon_cfgs);
	let reserve = Blip36Reserve::OnePercent;
	let config = blip36_config(reserve, 0, 0);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[Some(config.clone()), Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let provider_id = nodes[PROVIDER].node.get_our_node_id();
	let channel_id = blip36_open_channel_with_reserve(&nodes, reserve, 40_000_000);
	let prev_funding_txid = blip36_funding_txid(&nodes[WALLET]);
	let h = Harness::new(channel_id);
	let (preimage, payment_hash, ..) =
		route_payment(&nodes[WALLET], &[&nodes[PROVIDER]], 1_000_000);

	let handshake = blip36_wallet_starts_splice(
		&nodes[PROVIDER],
		&nodes[WALLET],
		channel_id,
		Blip36WalletSplice::In,
		None,
	);
	nodes[WALLET].node.handle_splice_ack(provider_id, &handshake.splice_ack);
	for node in [PROVIDER, WALLET] {
		nodes[node].chain_monitor.pause_flush.store(true, Ordering::Release);
		persist(&nodes, &h, node);
	}
	complete_interactive_funding_negotiation_for_both(
		&nodes[WALLET],
		&nodes[PROVIDER],
		channel_id,
		handshake.wallet_contribution.clone(),
		None,
		handshake.splice_ack.funding_contribution_satoshis,
		handshake.new_funding_script(),
	);
	h.round_txid.set(Some(blip36_being_signed_txid(&nodes[WALLET])));

	// The provider's update completes: its `commitment_signed` goes out, and is lost.
	persist(&nodes, &h, PROVIDER);
	handle_events(&nodes, &h, PROVIDER);
	let lost = nodes[PROVIDER].node.get_and_clear_pending_msg_events();
	assert!(matches!(lost[..], [MessageSendEvent::UpdateHTLCs { .. }]), "{lost:?}");
	// The wallet signs; its `commitment_signed` reaches the provider, whose `tx_signatures` go
	// out once that is written, and are lost.
	handle_events(&nodes, &h, WALLET);
	assert!(sign_if_asked(&nodes, &h, WALLET));
	persist(&nodes, &h, WALLET);
	assert_eq!(deliver(&nodes, &h, WALLET, false), 1);
	persist(&nodes, &h, PROVIDER);
	handle_events(&nodes, &h, PROVIDER);
	let lost = nodes[PROVIDER].node.get_and_clear_pending_msg_events();
	assert!(matches!(lost[..], [MessageSendEvent::SendTxSignatures { .. }]), "{lost:?}");

	// The provider claims the payment: an update in flight, not written.
	nodes[PROVIDER].node.claim_funds(preimage);
	assert_eq!(nodes[PROVIDER].chain_monitor.chain_monitor.pending_operation_count(), 1);

	// The connection drops and comes back. The wallet asks for the provider's
	// `commitment_signed`; the provider resends it at once.
	disconnect(&nodes, &h);
	reconnect(&nodes, &h);
	let wallet_reestablish = core::mem::take(&mut h.held.borrow_mut()[WALLET]);
	let wallet_id = nodes[WALLET].node.get_our_node_id();
	match &wallet_reestablish[..] {
		[MessageSendEvent::SendChannelReestablish { msg, .. }] => {
			nodes[PROVIDER].node.handle_channel_reestablish(wallet_id, msg);
		},
		msg_events => panic!("{msg_events:?}"),
	}
	let resent = nodes[PROVIDER].node.get_and_clear_pending_msg_events();
	assert!(
		resent.iter().any(|msg_event| matches!(
			msg_event,
			MessageSendEvent::UpdateHTLCs { updates, .. } if updates.commitment_signed.len() == 1
		)),
		"{resent:?}"
	);
	// Its `tx_signatures` are held by LDK's own rule at the reestablish (upstream's, left as
	// is): while any monitor update is in progress they are not resent, and nothing resends them
	// when that update completes. The round waits for the next reconnection.
	assert!(
		!resent
			.iter()
			.any(|msg_event| matches!(msg_event, MessageSendEvent::SendTxSignatures { .. })),
		"{resent:?}"
	);
	assert_eq!(nodes[PROVIDER].chain_monitor.chain_monitor.pending_operation_count(), 1);
	h.held.borrow_mut()[PROVIDER].extend(resent);
	assert!(!h.tx_signatures_delivered.get()[PROVIDER]);
	pump(&nodes, &h);
	assert!(!h.tx_signatures_delivered.get()[PROVIDER]);
	assert_eq!(blip36_funding_txid(&nodes[WALLET]), prev_funding_txid);
	disconnect(&nodes, &h);
	reconnect(&nodes, &h);
	pump(&nodes, &h);
	assert!(h.tx_signatures_delivered.get()[PROVIDER]);
	for node in [PROVIDER, WALLET] {
		assert_eq!(blip36_funding_txid(&nodes[node]), h.round_txid.get().unwrap());
		nodes[node].chain_source.remove_watched_by_txid(prev_funding_txid);
		nodes[node].chain_monitor.pause_flush.store(false, Ordering::Release);
		let _ = nodes[node].tx_broadcaster.txn_broadcast();
	}
	let events = core::mem::take(&mut *h.events.borrow_mut());
	assert!(events[PROVIDER].iter().any(|event| matches!(
		event,
		Event::PaymentClaimed { payment_hash: claimed, .. } if *claimed == payment_hash
	)));
	blip36_assert_payments_flow(&nodes[PROVIDER], &nodes[WALLET]);
}
