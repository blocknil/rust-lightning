// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Blocknil patch (LDK API, bLIP-36 F8): `ChannelManager::outbound_htlcs_fit_after_splice_in`,
//! the room a seller of liquidity checks before it sells. Its answer before a splice-in is
//! compared with the limit LDK reports once that splice has locked, to the msat; the HTLC count
//! is shown at its edge.
//!
//! Design: infra `docs/notes/blip36-stage-f-f8-design.md` §6.

use super::*;

/// The largest single amount the API says fits after adding `added_sat`.
fn predicted_limit_msat(
	node: &Node, channel_id: ChannelId, peer: PublicKey, added_sat: u64,
) -> u64 {
	let fits = |amount: u64| {
		node.node
			.outbound_htlcs_fit_after_splice_in(&channel_id, &peer, added_sat, &[amount])
			.unwrap()
	};
	let (mut lo, mut hi) = (0u64, (added_sat + 1_000_000) * 1000);
	assert!(fits(lo) && !fits(hi));
	while hi - lo > 1 {
		let mid = lo + (hi - lo) / 2;
		if fits(mid) {
			lo = mid;
		} else {
			hi = mid;
		}
	}
	lo
}

fn do_test_room_after_splice_in_is_the_limit_once_locked(announced: bool) {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	// A small in-flight maximum, so that before the lock it is the limit; on a private channel
	// the lock raises it to the channel's new value (Blocknil patch), on an announced one not.
	config.channel_handshake_config.announced_channel_max_inbound_htlc_value_in_flight_percentage =
		20;
	config
		.channel_handshake_config
		.unannounced_channel_max_inbound_htlc_value_in_flight_percentage = 20;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_id_1 = nodes[1].node.get_our_node_id();

	let initial_channel_value_sat = 100_000;
	// Most of our side is the peer's from the open, so the balance limits us too.
	let push = 85_000_000;
	let channel_id = if announced {
		create_announced_chan_between_nodes_with_value(
			&nodes,
			0,
			1,
			initial_channel_value_sat,
			push,
		)
		.2
	} else {
		let (ready, _) = create_unannounced_chan_between_nodes_with_value(
			&nodes,
			0,
			1,
			initial_channel_value_sat,
			push,
		);
		ready.channel_id
	};

	let added_sat = 150_000;
	let before = nodes[0].node.list_channels()[0].next_outbound_htlc_limit_msat;
	provide_utxo_reserves(&nodes, 2, Amount::from_sat(added_sat));
	let contribution =
		do_initiate_splice_in(&nodes[0], &nodes[1], channel_id, Amount::from_sat(added_sat));
	let (splice_tx, new_funding_script) =
		splice_channel(&nodes[0], &nodes[1], channel_id, contribution);
	// What the splice really adds: coin selection may leave a few sats more than asked in the
	// channel, rather than a dust change.
	let new_value_sat = splice_tx
		.output
		.iter()
		.find(|txout| txout.script_pubkey == new_funding_script)
		.unwrap()
		.value
		.to_sat();
	let added_sat = new_value_sat - initial_channel_value_sat;
	// Asked while the splice is pending: the answer is on the channel's current funding.
	let predicted = predicted_limit_msat(&nodes[0], channel_id, node_id_1, added_sat);
	assert!(predicted > before, "the funds add room: {} after, {} now", predicted, before);

	mine_transaction(&nodes[0], &splice_tx);
	mine_transaction(&nodes[1], &splice_tx);
	connect_blocks(&nodes[0], ANTI_REORG_DELAY - 1);
	connect_blocks(&nodes[1], ANTI_REORG_DELAY - 1);
	let splice_locked = get_event_msg!(nodes[0], MessageSendEvent::SendSpliceLocked, node_id_1);
	// The helper's `is_0conf` only says whether announcement signatures follow, which they
	// don't on a private channel.
	lock_splice(&nodes[0], &nodes[1], &splice_locked, !announced, &[]);

	let after = nodes[0].node.list_channels()[0].next_outbound_htlc_limit_msat;
	assert_eq!(nodes[0].node.list_channels()[0].channel_value_satoshis, new_value_sat);
	assert_eq!(predicted, after, "the answer before the splice is the limit once it locked");
	// Nothing to add now: the same limit.
	assert_eq!(predicted_limit_msat(&nodes[0], channel_id, node_id_1, 0), after);
	if announced {
		// The in-flight maximum is not raised on an announced channel: it is the limit, before
		// and after.
		assert_eq!(after, 20_000_000);
	} else {
		assert!(after > 20_000_000, "the lock raised the in-flight maximum");
	}
	if !announced {
		// Two HTLCs: the fee of the second counts. With half the limit sent first, the most the
		// API lets a second carry is LDK's limit once the first is in flight.
		let first = after / 2;
		let fits_second = |second: u64| {
			nodes[0]
				.node
				.outbound_htlcs_fit_after_splice_in(&channel_id, &node_id_1, 0, &[first, second])
				.unwrap()
		};
		let (mut lo, mut hi) = (0u64, after);
		assert!(fits_second(lo) && !fits_second(hi));
		while hi - lo > 1 {
			let mid = lo + (hi - lo) / 2;
			if fits_second(mid) {
				lo = mid;
			} else {
				hi = mid;
			}
		}
		assert!(first + lo < after, "a second HTLC costs commitment fee");
		let (preimage, ..) = route_payment(&nodes[0], &[&nodes[1]], first);
		assert_eq!(nodes[0].node.list_channels()[0].next_outbound_htlc_limit_msat, lo);
		claim_payment(&nodes[0], &[&nodes[1]], preimage);
		return;
	}
	// And it is the limit: a payment of it goes through, as LDK's own limit says.
	let _ = send_payment(&nodes[0], &[&nodes[1]], after);
}

#[test]
fn test_room_after_splice_in_is_the_limit_once_locked() {
	do_test_room_after_splice_in_is_the_limit_once_locked(false);
	do_test_room_after_splice_in_is_the_limit_once_locked(true);
}

#[test]
fn test_room_after_splice_in_counts_the_htlcs_which_funds_dont_cure() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let mut config = test_default_channel_config();
	config.channel_handshake_config.our_max_accepted_htlcs = 3;
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, Some(config)]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let node_id_1 = nodes[1].node.get_our_node_id();
	let channel_id = create_announced_chan_between_nodes_with_value(&nodes, 0, 1, 100_000, 0).2;

	let fits = |added_sat: u64, amounts: &[u64]| {
		nodes[0]
			.node
			.outbound_htlcs_fit_after_splice_in(&channel_id, &node_id_1, added_sat, amounts)
			.unwrap()
	};
	assert!(fits(0, &[]), "nothing always fits");
	assert!(fits(10_000, &[1_000_000; 3]));
	assert!(!fits(10_000, &[1_000_000; 4]), "four HTLCs where the peer takes three");

	// Two pending: one more fits, two don't, however much is added.
	let _ = route_payment(&nodes[0], &[&nodes[1]], 1_000_000);
	let _ = route_payment(&nodes[0], &[&nodes[1]], 1_000_000);
	assert!(fits(10_000, &[1_000_000]));
	assert!(!fits(10_000, &[1_000_000; 2]));
	assert!(!fits(10_000_000, &[1_000_000; 2]));

	// The amounts are summed: two that fit alone may not fit together.
	let limit = predicted_limit_msat(&nodes[0], channel_id, node_id_1, 0);
	assert!(fits(0, &[limit]));
	assert!(!fits(0, &[limit / 2 + 1, limit / 2 + 1]) || limit < 2);

	let unknown = ChannelId([9; 32]);
	assert!(matches!(
		nodes[0].node.outbound_htlcs_fit_after_splice_in(&unknown, &node_id_1, 0, &[1]),
		Err(APIError::ChannelUnavailable { .. })
	));
}
