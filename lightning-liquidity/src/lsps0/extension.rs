// This file is Copyright its original authors, visible in version control
// history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE
// or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// You may not use this file except in accordance with one or both of these
// licenses.

//! Vendor extensions on the LSPS0 transport.
//!
//! bLIP-50 has every LSPS method name start with `lsps<N>.`, so that non-standard extensions can
//! define their own prefix. An [`LSPSExtensionHandler`] set on the [`LiquidityManager`] receives
//! the JSON-RPC messages on the LSPS0 transport that aren't LSPS's:
//! - a request or a notification whose `method` doesn't start with `lsps`;
//! - a response whose `id` is not one of the requests LSPS sent to that peer.
//!
//! A method starting with `lsps` never reaches the handler, and a response to an LSPS request never
//! does either. The handler gets the payload as received and does its own JSON-RPC: it answers its
//! requests, including -32601 "Method not found" for a method it doesn't know (bLIP-50), and
//! ignores a response whose id it didn't send. It sends with
//! [`LiquidityManager::send_extension_message`].
//!
//! [`LiquidityManager`]: crate::LiquidityManager
//! [`LiquidityManager::send_extension_message`]: crate::LiquidityManager::send_extension_message

use alloc::string::String;

use bitcoin::secp256k1::PublicKey;

use crate::lsps0::ser::{LSPSMessage, MAX_REQUEST_ID_LEN};

/// The largest payload of an LSPS0 message: BOLT 8's 65535 bytes less the 2-byte message type.
pub const MAX_LSPS_PAYLOAD_LEN: usize = 65533;

/// What a JSON-RPC message of an extension is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LSPSExtensionMessageKind {
	/// A request: it has a `method` and an `id`.
	Request,
	/// A response: it has an `id` and no `method`.
	Response,
	/// A notification: it has a `method` and no `id`.
	Notification,
}

impl LSPSExtensionMessageKind {
	/// Checks that `payload` is a JSON-RPC message an extension may send, and says what it is.
	///
	/// It must be a single JSON-RPC 2.0 object with no zero byte, of at most
	/// [`MAX_LSPS_PAYLOAD_LEN`] bytes; a `method`, if any, must be a string that doesn't start with
	/// `lsps`; an `id`, if any, a string of at most 256 bytes; a response needs an `id` and exactly
	/// one of `result` and `error`.
	pub fn of_outbound(payload: &str) -> Result<Self, &'static str> {
		if payload.len() > MAX_LSPS_PAYLOAD_LEN {
			return Err("payload too long");
		}
		if payload.as_bytes().contains(&0) {
			return Err("payload contains a zero byte");
		}
		let value: serde_json::Value =
			serde_json::from_str(payload).map_err(|_| "not a single JSON object")?;
		let object = value.as_object().ok_or("not a single JSON object")?;
		if object.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
			return Err("jsonrpc is not \"2.0\"");
		}
		let id = match object.get("id") {
			None => None,
			Some(id) => {
				let id = id.as_str().ok_or("id is not a string")?;
				if id.len() > MAX_REQUEST_ID_LEN {
					return Err("id too long");
				}
				Some(id)
			},
		};
		let kind = match object.get("method") {
			Some(method) => {
				let method = method.as_str().ok_or("method is not a string")?;
				if is_lsps_method(method) {
					return Err("method belongs to LSPS");
				}
				if object.contains_key("result") || object.contains_key("error") {
					return Err("a request or notification has no result or error");
				}
				if id.is_some() {
					Self::Request
				} else {
					Self::Notification
				}
			},
			None => {
				if id.is_none() {
					return Err("a response needs an id");
				}
				match (object.contains_key("result"), object.contains_key("error")) {
					(true, false) | (false, true) => Self::Response,
					_ => return Err("a response has exactly one of result and error"),
				}
			},
		};
		// The receiving side reads it with its own parser, which is stricter in places (a key
		// with an escape in it, for one): what it wouldn't take as this kind isn't sent.
		if LSPSMessage::extension_kind(payload) != Some(kind) {
			return Err("not read back as an extension message of the same kind");
		}
		Ok(kind)
	}
}

/// Whether `method` is LSPS's: bLIP-50 has every LSPS method start with `lsps<N>.`. Anything
/// starting with `lsps` is kept for LSPS, so an extension can never take one of its names.
pub(crate) fn is_lsps_method(method: &str) -> bool {
	method.starts_with("lsps")
}

/// Receives the JSON-RPC messages of a vendor extension on the LSPS0 transport (see the module
/// documentation for which ones).
///
/// It is called from [`CustomMessageHandler::handle_custom_message`], so it must return quickly and
/// must not call back into the `PeerManager`.
///
/// [`CustomMessageHandler::handle_custom_message`]: lightning::ln::peer_handler::CustomMessageHandler::handle_custom_message
pub trait LSPSExtensionHandler: Send + Sync {
	/// A message from `counterparty_node_id`, the node id the peer proved in the BOLT 8 handshake.
	/// `payload` is the message as received: exactly one JSON object, with nothing after it and no
	/// zero byte, whose `id`, if any, is a string of at most 256 bytes; everything else in it is
	/// unchecked (it may lack `jsonrpc`, or carry a `result` beside a `method`).
	///
	/// Any peer can make this be called once per message it sends, so it must stay cheap and
	/// bounded.
	fn handle_message(
		&self, counterparty_node_id: PublicKey, kind: LSPSExtensionMessageKind, payload: String,
	);
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn outbound_kinds() {
		use LSPSExtensionMessageKind::*;
		let ok = [
			(r#"{"jsonrpc":"2.0","id":"a","method":"vendor.x","params":{}}"#, Request),
			(r#"{"jsonrpc":"2.0","method":"vendor.y","params":{}}"#, Notification),
			(r#"{"jsonrpc":"2.0","id":"a","result":{}}"#, Response),
			(r#"{"jsonrpc":"2.0","id":"a","error":{"code":-32601,"message":"m"}}"#, Response),
		];
		for (payload, kind) in ok {
			assert_eq!(LSPSExtensionMessageKind::of_outbound(payload), Ok(kind), "{}", payload);
		}
		let long_id =
			alloc::format!(r#"{{"jsonrpc":"2.0","id":"{}","result":{{}}}}"#, "a".repeat(257));
		let long_payload = alloc::format!(
			r#"{{"jsonrpc":"2.0","method":"vendor.y","params":{{"p":"{}"}}}}"#,
			"a".repeat(MAX_LSPS_PAYLOAD_LEN)
		);
		let refused = [
			r#"{"jsonrpc":"2.0","id":"a","method":"lsps0.list_protocols","params":{}}"#,
			r#"{"jsonrpc":"2.0","method":"lsps5.webhook_registered","params":{}}"#,
			r#"{"jsonrpc":"2.0","id":"a","method":7}"#,
			r#"{"jsonrpc":"2.0","id":7,"result":{}}"#,
			r#"{"jsonrpc":"2.0","result":{}}"#,
			r#"{"jsonrpc":"2.0","id":"a"}"#,
			r#"{"jsonrpc":"2.0","id":"a","result":{},"error":{}}"#,
			r#"{"jsonrpc":"2.0","id":"a","method":"vendor.x","result":{}}"#,
			r#"{"id":"a","result":{}}"#,
			r#"{"jsonrpc":"2.0","id":"a","result":{}} {}"#,
			r#"[]"#,
			r#"{"jsonrpc":"2.0","id":"a","\u0072esult":{}}"#,
			r#"{"jsonrpc":"2.0","id":"a","method":"\u006csps0.list_protocols","params":{}}"#,
			"{\"jsonrpc\":\"2.0\",\"id\":\"a\",\"result\":\"\u{0}\"}",
			&long_id,
			&long_payload,
		];
		for payload in refused {
			assert!(LSPSExtensionMessageKind::of_outbound(payload).is_err(), "{}", payload);
		}
	}
}
