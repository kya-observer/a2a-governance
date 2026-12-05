//! End-to-end Rust tests for the reference A2A governance gateway.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::time::{SystemTime, UNIX_EPOCH};

use a2a_gov_binding::{
    AuthState, Hello, PresentationMeta, continuation_message, hello_message, read_receipt,
    read_status,
};
use a2a_gov_card::{VerifyOptions, verify as verify_card};
use a2a_gov_extension::EXTENSION_URI;
use a2a_gov_extension::errors::{DenyReason, ErrorProfile, GovernanceError};
use a2a_gov_grok_gateway::{ApproveOptions, Gateway, GatewayConfig, TOOL_META_URI};
use a2a_gov_mandate::{Disclosable, SigningKey, join, present};
use a2a_gov_receipt::Receipt;
use serde_json::{Map, Value, json};

fn now_secs() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}

fn with_tool_meta(mut msg: Value, query: &str, fields: &[&str]) -> Value {
    msg["metadata"][TOOL_META_URI] = json!({ "query": query, "fields": fields });
    msg
}

fn closed_mandate(task_id: &str, fields: &[&str]) -> Map<String, Value> {
    serde_json::from_value(json!({
        "vct": "mandate.access.1",
        "method": "SendMessage",
        "task_id": task_id,
        "authorization_details": [{
            "type": "reading",
            "actions": ["search"],
            "fields": fields,
        }],
    }))
    .unwrap()
}

#[test]
fn agent_card_is_signed_and_declares_required_extension() {
    let gw = Gateway::new(GatewayConfig::default());
    let card = gw.agent_card().unwrap();
    let card_jwk = gw.card_jwk();
    let verified = verify_card(
        &card,
        |kid| (kid == "card-1").then(|| card_jwk.clone()),
        &VerifyOptions::default(),
    )
    .unwrap();
    assert_eq!(verified.kid, "card-1");
    let exts = card["capabilities"]["extensions"].as_array().unwrap();
    assert_eq!(exts[0]["uri"], EXTENSION_URI);
    assert_eq!(exts[0]["required"], true);
}

#[test]
fn missing_extension_header_is_refused() {
    let gw = Gateway::new(GatewayConfig::default());
    let resp = gw.handle_json_rpc(
        None,
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "GetTask" }),
    );
    assert_eq!(resp["error"]["code"], -32008);
}

#[test]
fn full_mandate_flow_passes_and_logs_chained_receipt() {
    let gw = Gateway::new(GatewayConfig::default());
    let agent_key = SigningKey::generate().with_kid("grok-agent-1");

    let hello = with_tool_meta(
        hello_message(
            "m-hello",
            "ctx-1",
            "Search Rust articles",
            &Hello {
                holder_jwk: agent_key.public_jwk().to_value(),
            },
        ),
        "Rust",
        &["title", "published"],
    );
    let resp = gw.handle_json_rpc(
        Some(EXTENSION_URI),
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "SendMessage", "params": { "message": hello } }),
    );
    let task = &resp["result"];
    let task_id = task["id"].as_str().unwrap().to_owned();
    assert_eq!(task["status"]["state"], "TASK_STATE_AUTH_REQUIRED");

    let AuthState::Pending(req) = read_status(&task["status"]).unwrap().unwrap() else {
        panic!("expected Pending auth state");
    };
    assert!(req.approval_url.starts_with("https://"));

    gw.approve_challenge(&req.challenge_id, ApproveOptions::default())
        .unwrap();

    let polled = gw.handle_json_rpc(
        Some(EXTENSION_URI),
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "GetTask", "params": { "id": task_id } }),
    );
    let AuthState::Approved(approved) = read_status(&polled["result"]["status"]).unwrap().unwrap()
    else {
        panic!("expected Approved auth state");
    };

    let closing = present(
        &approved.mandate,
        &closed_mandate(&task_id, &["title", "published"]),
        &Disclosable::default(),
        &agent_key,
        &approved.aud,
        &approved.nonce,
        now_secs(),
    )
    .unwrap();
    let chain = join(&[&approved.mandate, &closing]);
    let cont = with_tool_meta(
        continuation_message(
            "m-cont",
            &task_id,
            "ctx-1",
            "Continuing with mandate",
            &PresentationMeta {
                presentation: chain.clone(),
                nonce: approved.nonce,
            },
        ),
        "Rust",
        &["title", "published"],
    );

    let completed = gw.handle_json_rpc(
        Some(EXTENSION_URI),
        &json!({ "jsonrpc": "2.0", "id": 3, "method": "SendMessage", "params": { "message": cont } }),
    );
    assert_eq!(
        completed["result"]["status"]["state"],
        "TASK_STATE_COMPLETED"
    );

    let artifact = &completed["result"]["artifacts"][0];
    let text = artifact["parts"][0]["text"].as_str().unwrap();
    assert!(text.contains("Zero-Copy Parsing in Rust"));
    assert!(!text.contains("SECRET:"));

    let meta = read_receipt(artifact).unwrap().unwrap();
    let receipt = Receipt::verify(&meta.receipt, &gw.verifier_jwk()).unwrap();
    assert_eq!(receipt.released(), &["title", "published"]);

    let audit = gw.audit_snapshot().unwrap();
    assert_eq!(audit["verified"], true);
    assert_eq!(audit["entries"].as_array().unwrap().len(), 1);
}

#[test]
fn overreach_beyond_approved_fields_is_denied_and_audited() {
    let gw = Gateway::new(GatewayConfig::default());
    let agent_key = SigningKey::generate().with_kid("grok-agent-2");

    let hello = with_tool_meta(
        hello_message(
            "m-1",
            "ctx-2",
            "Search Rust articles",
            &Hello {
                holder_jwk: agent_key.public_jwk().to_value(),
            },
        ),
        "Rust",
        &["title", "published"],
    );
    let resp = gw.handle_json_rpc(
        Some(EXTENSION_URI),
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "SendMessage", "params": { "message": hello } }),
    );
    let task_id = resp["result"]["id"].as_str().unwrap().to_owned();
    let AuthState::Pending(req) = read_status(&resp["result"]["status"]).unwrap().unwrap() else {
        panic!("expected Pending");
    };
    gw.approve_challenge(
        &req.challenge_id,
        ApproveOptions {
            allowed_fields: Some(vec!["title".into(), "published".into()]),
            ..ApproveOptions::default()
        },
    )
    .unwrap();

    let polled = gw.handle_json_rpc(
        Some(EXTENSION_URI),
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "GetTask", "params": { "id": task_id } }),
    );
    let AuthState::Approved(approved) = read_status(&polled["result"]["status"]).unwrap().unwrap()
    else {
        panic!("expected Approved");
    };

    // Simulated compromised LLM trying to read private_notes beyond its mandate.
    let closing = present(
        &approved.mandate,
        &closed_mandate(&task_id, &["title", "private_notes"]),
        &Disclosable::default(),
        &agent_key,
        &approved.aud,
        &approved.nonce,
        now_secs(),
    )
    .unwrap();
    let chain = join(&[&approved.mandate, &closing]);
    let cont = with_tool_meta(
        continuation_message(
            "m-2",
            &task_id,
            "ctx-2",
            "Escalating to private_notes",
            &PresentationMeta {
                presentation: chain,
                nonce: approved.nonce,
            },
        ),
        "Rust",
        &["title", "private_notes"],
    );

    let denied = gw.handle_json_rpc(
        Some(EXTENSION_URI),
        &json!({ "jsonrpc": "2.0", "id": 3, "method": "SendMessage", "params": { "message": cont } }),
    );
    let parsed = ErrorProfile::new("vault.kya.observer")
        .parse(&denied["error"])
        .unwrap();
    assert!(matches!(
        parsed,
        GovernanceError::Deny {
            reason: DenyReason::InvalidMandate,
            ..
        }
    ));

    let audit = gw.audit_snapshot().unwrap();
    assert_eq!(audit["verified"], true);
    assert_eq!(audit["entries"].as_array().unwrap().len(), 1);
}

#[test]
fn surface_denial_rejects_task() {
    let gw = Gateway::new(GatewayConfig::default());
    let agent_key = SigningKey::generate().with_kid("grok-agent-3");
    let hello = hello_message(
        "m-1",
        "ctx-3",
        "Search vault",
        &Hello {
            holder_jwk: agent_key.public_jwk().to_value(),
        },
    );
    let resp = gw.handle_json_rpc(
        Some(EXTENSION_URI),
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "SendMessage", "params": { "message": hello } }),
    );
    let task_id = resp["result"]["id"].as_str().unwrap().to_owned();
    let AuthState::Pending(req) = read_status(&resp["result"]["status"]).unwrap().unwrap() else {
        panic!("expected Pending");
    };
    gw.deny_challenge(&req.challenge_id, "user declined")
        .unwrap();

    let polled = gw.handle_json_rpc(
        Some(EXTENSION_URI),
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "GetTask", "params": { "id": task_id } }),
    );
    assert_eq!(polled["result"]["status"]["state"], "TASK_STATE_REJECTED");
    assert!(matches!(
        read_status(&polled["result"]["status"]).unwrap().unwrap(),
        AuthState::Denied { .. }
    ));
}
