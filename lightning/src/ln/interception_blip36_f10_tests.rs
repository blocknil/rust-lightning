// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Blocknil patch (LDK API, bLIP-36 F10): `Event::HTLCHandlingFailed::prev_htlc_ids`, so a node
//! that relayed a held HTLC knows which one failed by identity: two HTLCs of the same amount on
//! the same channel differ only by their id.
//!
//! Design: infra `docs/notes/blip36-stage-f-design.md` §F10, stage H decision 3.

use super::*;
use crate::ln::types::ChannelId;
use crate::types::payment::PaymentHash;
use crate::util::ser::{MaybeReadable, Writeable};

/// The `HTLCHandlingFailed` events among `events`, as (channel ids, htlc ids).
fn failed_ids(events: &[Event]) -> Vec<(Vec<ChannelId>, Vec<u64>)> {
	events
		.iter()
		.filter_map(|event| match event {
			Event::HTLCHandlingFailed { prev_channel_ids, prev_htlc_ids, .. } => {
				Some((prev_channel_ids.clone(), prev_htlc_ids.clone()))
			},
			_ => None,
		})
		.collect()
}

#[test]
fn a_forward_failed_downstream_names_its_htlc_by_id_not_amount() {
	// Two HTLCs of the same amount on the same channel; the second fails downstream. The event
	// names it (id 1), not the first (id 0).
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &[None, None, None]);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);
	let chan_0_1 = create_announced_chan_between_nodes(&nodes, 0, 1).2;
	let chan_1_2 = create_announced_chan_between_nodes(&nodes, 1, 2).2;
	let node_1_id = nodes[1].node.get_our_node_id();
	let node_2_id = nodes[2].node.get_our_node_id();

	let _first = route_payment(&nodes[0], &[&nodes[1], &nodes[2]], 100_000);
	let (_, payment_hash, ..) = route_payment(&nodes[0], &[&nodes[1], &nodes[2]], 100_000);

	nodes[2].node.fail_htlc_backwards(&payment_hash);
	let fail_type = HTLCHandlingFailureType::Receive { payment_hash };
	expect_and_process_pending_htlcs_and_htlc_handling_failed(&nodes[2], &[fail_type]);
	check_added_monitors(&nodes[2], 1);
	let updates = get_htlc_update_msgs(&nodes[2], &node_1_id);
	nodes[1].node.handle_update_fail_htlc(node_2_id, &updates.update_fail_htlcs[0]);
	do_commitment_signed_dance(&nodes[1], &nodes[2], &updates.commitment_signed, false, false);

	let events = nodes[1].node.get_and_clear_pending_events();
	assert_eq!(failed_ids(&events), vec![(vec![chan_0_1], vec![1])], "{events:?}");
	match &events[0] {
		Event::HTLCHandlingFailed { failure_type, .. } => assert_eq!(
			*failure_type,
			HTLCHandlingFailureType::Forward { node_id: Some(node_2_id), channel_id: chan_1_2 }
		),
		event => panic!("{event:?}"),
	}
}

#[test]
fn an_intercepted_htlc_failed_back_names_its_htlc_by_id() {
	// The path a held part takes when it is failed before its relay: the event names it too.
	let chanmon_cfgs = create_chanmon_cfgs(3);
	let node_cfgs = create_node_cfgs(3, &chanmon_cfgs);
	let mut intercept_config = test_default_channel_config();
	intercept_config.htlc_interception_flags = HTLCInterceptionFlags::ToOnlinePrivateChannels as u8;
	intercept_config.accept_forwards_to_priv_channels = true;
	let node_chanmgrs = create_node_chanmgrs(3, &node_cfgs, &[None, Some(intercept_config), None]);
	let nodes = create_network(3, &node_cfgs, &node_chanmgrs);
	let chan_0_1 = create_announced_chan_between_nodes(&nodes, 0, 1).2;
	create_unannounced_chan_between_nodes_with_value(&nodes, 1, 2, 100_000, 0);

	let mut intercept_ids = Vec::new();
	for _ in 0..2 {
		let (route, payment_hash, _, payment_secret) =
			get_route_and_payment_hash!(nodes[0], nodes[2], 10_000);
		let onion = RecipientOnionFields::secret_only(payment_secret, 10_000);
		let id = PaymentId(payment_hash.0);
		nodes[0].node.send_payment_with_route(route, payment_hash, onion, id).unwrap();
		check_added_monitors(&nodes[0], 1);
		let ev = SendEvent::from_node(&nodes[0]);
		nodes[1].node.handle_update_add_htlc(nodes[0].node.get_our_node_id(), &ev.msgs[0]);
		do_commitment_signed_dance(&nodes[1], &nodes[0], &ev.commitment_msg, false, true);
		expect_and_process_pending_htlcs(&nodes[1], false);
		match &nodes[1].node.get_and_clear_pending_events()[..] {
			[Event::HTLCIntercepted { intercept_id, .. }] => intercept_ids.push(*intercept_id),
			events => panic!("{events:?}"),
		}
	}

	nodes[1].node.fail_intercepted_htlc(intercept_ids[1]).unwrap();
	let events = nodes[1].node.get_and_clear_pending_events();
	assert_eq!(failed_ids(&events), vec![(vec![chan_0_1], vec![1])], "{events:?}");
}

#[test]
fn the_ids_read_back_and_an_event_without_them_reads_empty() {
	let event = Event::HTLCHandlingFailed {
		prev_channel_ids: vec![ChannelId([1; 32]), ChannelId([2; 32])],
		failure_type: HTLCHandlingFailureType::Receive { payment_hash: PaymentHash([3; 32]) },
		failure_reason: Some(LocalHTLCFailureReason::UnknownNextPeer.into()),
		prev_htlc_ids: vec![7, 9],
	};
	let read = |bytes: Vec<u8>| -> Event { MaybeReadable::read(&mut &bytes[..]).unwrap().unwrap() };
	assert_eq!(read(event.encode()), event);

	// Written as a build without the field writes it: no TLV 5 (empty vecs aren't written).
	let old = Event::HTLCHandlingFailed {
		prev_channel_ids: vec![ChannelId([1; 32])],
		failure_type: HTLCHandlingFailureType::Receive { payment_hash: PaymentHash([3; 32]) },
		failure_reason: None,
		prev_htlc_ids: Vec::new(),
	};
	match read(old.encode()) {
		Event::HTLCHandlingFailed { prev_htlc_ids, .. } => assert!(prev_htlc_ids.is_empty()),
		event => panic!("{event:?}"),
	}
}
