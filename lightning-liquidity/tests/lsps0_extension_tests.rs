#![cfg(all(test, feature = "time"))]

mod common;

use common::{create_service_and_client_nodes, get_lsps_message, LSPSNodes};

use lightning_liquidity::events::LiquidityEvent;
use lightning_liquidity::lsps0::event::LSPS0ClientEvent;
use lightning_liquidity::lsps0::extension::{LSPSExtensionHandler, LSPSExtensionMessageKind};
use lightning_liquidity::lsps0::ser::RawLSPSMessage;
use lightning_liquidity::lsps1::client::LSPS1ClientConfig;
use lightning_liquidity::lsps1::msgs::LSPS1Options;
use lightning_liquidity::lsps1::service::LSPS1ServiceConfig;
use lightning_liquidity::lsps2::client::LSPS2ClientConfig;
use lightning_liquidity::lsps2::service::LSPS2ServiceConfig;
use lightning_liquidity::lsps5::client::LSPS5ClientConfig;
use lightning_liquidity::lsps5::service::LSPS5ServiceConfig;
use lightning_liquidity::utils::time::DefaultTimeProvider;
use lightning_liquidity::{LiquidityClientConfig, LiquidityServiceConfig};

use lightning::ln::functional_test_utils::{
	create_chanmon_cfgs, create_network, create_node_cfgs, create_node_chanmgrs,
};
use lightning::ln::peer_handler::CustomMessageHandler;

use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};

use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Default)]
struct Recorder(Mutex<Vec<(PublicKey, LSPSExtensionMessageKind, String)>>);

impl LSPSExtensionHandler for Recorder {
	fn handle_message(&self, peer: PublicKey, kind: LSPSExtensionMessageKind, payload: String) {
		self.0.lock().unwrap().push((peer, kind, payload));
	}
}

impl Recorder {
	fn take(&self) -> Vec<(PublicKey, LSPSExtensionMessageKind, String)> {
		std::mem::take(&mut *self.0.lock().unwrap())
	}
}

fn lsps_service_and_client_configs() -> (LiquidityServiceConfig, LiquidityClientConfig) {
	let promise_secret = [42; 32];
	let lsps2_service_config = LSPS2ServiceConfig { promise_secret };
	let lsps1_service_config = {
		let supported_options = LSPS1Options {
			min_required_channel_confirmations: 0,
			min_funding_confirms_within_blocks: 6,
			supports_zero_channel_reserve: true,
			max_channel_expiry_blocks: 144,
			min_initial_client_balance_sat: 10_000_000,
			max_initial_client_balance_sat: 100_000_000,
			min_initial_lsp_balance_sat: 100_000,
			max_initial_lsp_balance_sat: 100_000_000,
			min_channel_balance_sat: 100_000,
			max_channel_balance_sat: 100_000_000,
		};
		LSPS1ServiceConfig { supported_options }
	};
	let lsps5_service_config = LSPS5ServiceConfig::default();
	let service_config = LiquidityServiceConfig {
		lsps1_service_config: Some(lsps1_service_config),
		lsps2_service_config: Some(lsps2_service_config),
		lsps5_service_config: Some(lsps5_service_config),
		advertise_service: true,
	};

	let lsps2_client_config = LSPS2ClientConfig::default();
	let lsps1_client_config: LSPS1ClientConfig = LSPS1ClientConfig { max_channel_fees_msat: None };
	let lsps5_client_config = LSPS5ClientConfig::default();
	let client_config = LiquidityClientConfig {
		lsps1_client_config: Some(lsps1_client_config),
		lsps2_client_config: Some(lsps2_client_config),
		lsps5_client_config: Some(lsps5_client_config),
	};

	(service_config, client_config)
}

#[test]
fn extension_request_reaches_the_handler_and_lsps_never_does() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let (service_config, client_config) = lsps_service_and_client_configs();
	let service_node_id = nodes[0].node.get_our_node_id();
	let client_node_id = nodes[1].node.get_our_node_id();
	let LSPSNodes { mut service_node, client_node } = create_service_and_client_nodes(
		nodes,
		service_config,
		client_config,
		Arc::new(DefaultTimeProvider),
	);
	let recorder = Arc::new(Recorder::default());
	service_node.liquidity_manager.set_extension_handler(recorder.clone());

	// A vendor request reaches the handler as it came, and the manager sends nothing.
	let payload = r#"{"jsonrpc":"2.0","id":"v1","method":"vendor.get_config","params":{"x":[1]}}"#;
	service_node
		.liquidity_manager
		.handle_custom_message(RawLSPSMessage { payload: payload.to_string() }, client_node_id)
		.unwrap();
	assert_eq!(
		recorder.take(),
		vec![(client_node_id, LSPSExtensionMessageKind::Request, payload.to_string())]
	);
	assert!(service_node.liquidity_manager.get_and_clear_pending_msg().is_empty());

	// So does a vendor notification, and an error object LSPS couldn't read.
	let payload = r#"{"jsonrpc":"2.0","method":"vendor.hello","params":{}}"#;
	service_node
		.liquidity_manager
		.handle_custom_message(RawLSPSMessage { payload: payload.to_string() }, client_node_id)
		.unwrap();
	let payload = r#"{"jsonrpc":"2.0","id":"v9","error":{"code":-1,"message":"m","data":{"a":1}}}"#;
	service_node
		.liquidity_manager
		.handle_custom_message(RawLSPSMessage { payload: payload.to_string() }, client_node_id)
		.unwrap();
	let kinds: Vec<_> = recorder.take().into_iter().map(|(_, kind, _)| kind).collect();
	assert_eq!(
		kinds,
		vec![LSPSExtensionMessageKind::Notification, LSPSExtensionMessageKind::Response]
	);

	// An unknown `lsps` method never reaches it: LSPS answers -32601.
	let payload = r#"{"jsonrpc":"2.0","id":"v2","method":"lsps9.get_info","params":{}}"#;
	assert!(service_node
		.liquidity_manager
		.handle_custom_message(RawLSPSMessage { payload: payload.to_string() }, client_node_id)
		.is_err());
	assert!(recorder.take().is_empty());
	let answer = get_lsps_message!(service_node, client_node_id);
	let answer: serde_json::Value = serde_json::from_str(&answer.payload).unwrap();
	assert_eq!(answer["id"], "v2");
	assert_eq!(answer["error"]["code"], -32601);

	// A known one is LSPS's, and the peer is still served.
	client_node.liquidity_manager.lsps0_client_handler().list_protocols(&service_node_id);
	let request = get_lsps_message!(client_node, service_node_id);
	service_node.liquidity_manager.handle_custom_message(request, client_node_id).unwrap();
	assert!(recorder.take().is_empty());
	let response = get_lsps_message!(service_node, client_node_id);
	client_node.liquidity_manager.handle_custom_message(response, service_node_id).unwrap();
	assert!(matches!(
		client_node.liquidity_manager.next_event().unwrap(),
		LiquidityEvent::LSPS0Client(LSPS0ClientEvent::ListProtocolsResponse { .. })
	));
}

#[test]
fn extension_round_trip_beside_lsps() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let (service_config, client_config) = lsps_service_and_client_configs();
	let service_node_id = nodes[0].node.get_our_node_id();
	let client_node_id = nodes[1].node.get_our_node_id();
	let LSPSNodes { mut service_node, mut client_node } = create_service_and_client_nodes(
		nodes,
		service_config,
		client_config,
		Arc::new(DefaultTimeProvider),
	);
	let service_recorder = Arc::new(Recorder::default());
	let client_recorder = Arc::new(Recorder::default());
	service_node.liquidity_manager.set_extension_handler(service_recorder.clone());
	client_node.liquidity_manager.set_extension_handler(client_recorder.clone());

	// An LSPS request is in flight while the extension talks.
	client_node.liquidity_manager.lsps0_client_handler().list_protocols(&service_node_id);
	let lsps_request = get_lsps_message!(client_node, service_node_id);

	let request = r#"{"jsonrpc":"2.0","id":"ext-1","method":"vendor.get_config","params":{}}"#;
	assert_eq!(
		client_node
			.liquidity_manager
			.send_extension_message(&service_node_id, request.to_string())
			.unwrap(),
		LSPSExtensionMessageKind::Request
	);
	let sent = get_lsps_message!(client_node, service_node_id);
	assert_eq!(sent.payload, request);
	service_node.liquidity_manager.handle_custom_message(sent, client_node_id).unwrap();
	assert_eq!(service_recorder.take()[0].1, LSPSExtensionMessageKind::Request);

	let response = r#"{"jsonrpc":"2.0","id":"ext-1","result":{"config":"c"}}"#;
	let notification = r#"{"jsonrpc":"2.0","method":"vendor.config","params":{"config":"c"}}"#;
	for payload in [response, notification] {
		service_node
			.liquidity_manager
			.send_extension_message(&client_node_id, payload.to_string())
			.unwrap();
	}
	let sent = service_node.liquidity_manager.get_and_clear_pending_msg();
	assert_eq!(sent.len(), 2);
	for (to, msg) in sent {
		assert_eq!(to, client_node_id);
		client_node.liquidity_manager.handle_custom_message(msg, service_node_id).unwrap();
	}
	assert_eq!(
		client_recorder.take(),
		vec![
			(service_node_id, LSPSExtensionMessageKind::Response, response.to_string()),
			(service_node_id, LSPSExtensionMessageKind::Notification, notification.to_string()),
		]
	);

	// The answer to LSPS's own request still goes to LSPS, not to the extension.
	service_node.liquidity_manager.handle_custom_message(lsps_request, client_node_id).unwrap();
	let lsps_response = get_lsps_message!(service_node, client_node_id);
	client_node.liquidity_manager.handle_custom_message(lsps_response, service_node_id).unwrap();
	assert!(client_recorder.take().is_empty());
	assert!(matches!(
		client_node.liquidity_manager.next_event().unwrap(),
		LiquidityEvent::LSPS0Client(LSPS0ClientEvent::ListProtocolsResponse { .. })
	));

	// A message still queued when the peer disconnects is dropped, not sent on its next connection.
	client_node
		.liquidity_manager
		.send_extension_message(&service_node_id, request.to_string())
		.unwrap();
	client_node.liquidity_manager.peer_disconnected(service_node_id);
	assert!(client_node.liquidity_manager.get_and_clear_pending_msg().is_empty());

	// An extension can't send under an LSPS method name.
	let lsps = r#"{"jsonrpc":"2.0","id":"x","method":"lsps0.list_protocols","params":{}}"#;
	assert!(client_node
		.liquidity_manager
		.send_extension_message(&service_node_id, lsps.to_string())
		.is_err());
	assert!(client_node.liquidity_manager.get_and_clear_pending_msg().is_empty());
}

fn other_peer(byte: u8) -> PublicKey {
	PublicKey::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[byte; 32]).unwrap())
}

fn is_ignored<T: core::fmt::Debug>(result: Result<T, lightning::ln::msgs::LightningError>) -> bool {
	result.map_err(|e| e.err.starts_with("Ignoring message from peer")).unwrap_err()
}

#[test]
fn extension_edges() {
	let chanmon_cfgs = create_chanmon_cfgs(2);
	let node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
	let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
	let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
	let (service_config, client_config) = lsps_service_and_client_configs();
	let service_node_id = nodes[0].node.get_our_node_id();
	let client_node_id = nodes[1].node.get_our_node_id();
	let LSPSNodes { mut service_node, mut client_node } = create_service_and_client_nodes(
		nodes,
		service_config,
		client_config,
		Arc::new(DefaultTimeProvider),
	);
	let raw = |payload: &str| RawLSPSMessage { payload: payload.to_string() };

	// Without a handler, a client still treats a vendor notification as a bad message.
	let peer = other_peer(4);
	let notification = r#"{"jsonrpc":"2.0","method":"vendor.config","params":{}}"#;
	assert!(client_node.liquidity_manager.handle_custom_message(raw(notification), peer).is_err());
	assert!(is_ignored(
		client_node.liquidity_manager.handle_custom_message(raw(notification), peer)
	));
	// Its -32700 answer to that peer.
	assert_eq!(client_node.liquidity_manager.get_and_clear_pending_msg()[0].0, peer);

	let recorder = Arc::new(Recorder::default());
	let client_recorder = Arc::new(Recorder::default());
	service_node.liquidity_manager.set_extension_handler(recorder.clone());
	client_node.liquidity_manager.set_extension_handler(client_recorder.clone());
	let service = &service_node.liquidity_manager;
	let client = &client_node.liquidity_manager;

	// An `lsps` notification never reaches the handler: it is a bad message, as without one.
	let peer = other_peer(1);
	let lsps_notification = r#"{"jsonrpc":"2.0","method":"lsps9.event","params":{}}"#;
	assert!(service.handle_custom_message(raw(lsps_notification), peer).is_err());
	assert!(is_ignored(service.handle_custom_message(raw(lsps_notification), peer)));
	assert!(recorder.take().is_empty());
	assert_eq!(service.get_and_clear_pending_msg()[0].0, peer);

	// Nor does an escaped `lsps` method: it is that method, and LSPS answers it.
	let escaped = r#"{"jsonrpc":"2.0","id":"e1","method":"lsps0.list\u005fprotocols","params":{}}"#;
	service.handle_custom_message(raw(escaped), client_node_id).unwrap();
	assert!(recorder.take().is_empty());
	let answer = get_lsps_message!(service_node, client_node_id);
	let answer: serde_json::Value = serde_json::from_str(&answer.payload).unwrap();
	assert_eq!(answer["id"], "e1");
	assert!(answer["result"]["protocols"].is_array());

	// Data after the object, or a zero byte in it, is a bad message, not the handler's.
	let peer = other_peer(2);
	let trailing = r#"{"jsonrpc":"2.0","method":"vendor.x","params":{}} {}"#;
	assert!(service.handle_custom_message(raw(trailing), peer).is_err());
	assert!(is_ignored(service.handle_custom_message(raw(trailing), peer)));
	let peer = other_peer(3);
	let zero = "{\"jsonrpc\":\"2.0\",\"method\":\"vendor.x\",\"params\":\"\u{0}\"}";
	assert!(service.handle_custom_message(raw(zero), peer).is_err());
	assert!(recorder.take().is_empty());
	assert_eq!(service.get_and_clear_pending_msg().len(), 2);

	// Outbound, a key with an escape in it is refused: the peer's parser wouldn't read it.
	let escaped_key = r#"{"jsonrpc":"2.0","id":"a","\u0072esult":{}}"#;
	assert!(service.send_extension_message(&client_node_id, escaped_key.to_string()).is_err());

	// A wake-up follows a send, so a background processor sends it without waiting.
	let _ = service.get_pending_msgs_or_needs_persist_future().wait_timeout(Duration::ZERO);
	let future = service.get_pending_msgs_or_needs_persist_future();
	assert!(!future.wait_timeout(Duration::from_millis(10)));
	service.send_extension_message(&client_node_id, notification.to_string()).unwrap();
	assert!(future.wait_timeout(Duration::from_secs(1)));
	assert_eq!(service.get_and_clear_pending_msg().len(), 1);

	// In one round LSPS's messages go out first, the extension's after them.
	let request = r#"{"jsonrpc":"2.0","id":"ext-1","method":"vendor.get_config","params":{}}"#;
	client.send_extension_message(&service_node_id, request.to_string()).unwrap();
	client.lsps0_client_handler().list_protocols(&service_node_id);
	let sent = client.get_and_clear_pending_msg();
	assert_eq!(sent.len(), 2);
	let lsps_request: serde_json::Value = serde_json::from_str(&sent[0].1.payload).unwrap();
	assert_eq!(lsps_request["method"], "lsps0.list_protocols");
	assert_eq!(sent[1].1.payload, request);
	let lsps_id = lsps_request["id"].as_str().unwrap().to_string();

	// An extension request can't reuse the id of that LSPS request, to that peer only.
	let clash = format!(
		r#"{{"jsonrpc":"2.0","id":"{}","method":"vendor.get_config","params":{{}}}}"#,
		lsps_id
	);
	assert!(client.send_extension_message(&service_node_id, clash.clone()).is_err());
	let peer = other_peer(5);
	client.send_extension_message(&peer, clash).unwrap();
	assert_eq!(client.get_and_clear_pending_msg().len(), 1);

	// A response under that id from another peer is the extension's, not LSPS's.
	let response = format!(r#"{{"jsonrpc":"2.0","id":"{}","result":{{}}}}"#, lsps_id);
	client.handle_custom_message(raw(&response), peer).unwrap();
	assert_eq!(client_recorder.take(), vec![(peer, LSPSExtensionMessageKind::Response, response)]);
	assert!(client.next_event().is_none());
}
