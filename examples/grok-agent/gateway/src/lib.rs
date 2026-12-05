//! Reference A2A Delegation Governance gateway and out-of-band approval surface.
//!
//! Wires all six `a2a-gov-*` crates into a self-contained HTTP/JSON-RPC server
//! with no extra runtime dependencies:
//!
//! - `GET /.well-known/agent-card.json` serves an ES256-signed A2A Agent Card
//!   declaring the governance extension as required.
//! - `POST /a2a` handles JSON-RPC `SendMessage` and `GetTask`, requiring the
//!   `A2A-Extensions` header, pausing new tasks in `TASK_STATE_AUTH_REQUIRED`,
//!   verifying continuation presentations through [`a2a_gov_pdp::Engine`], and
//!   appending every signed receipt (pass or deny) to a hash-chained
//!   [`a2a_gov_receipt::log::Log`].
//! - `POST /surface/challenges/{id}/approve` and `/deny` model the trusted
//!   approval surface that lives outside the agent and its LLM.
//! - `GET /audit/receipts` exposes the verifier public key and the hash-chained
//!   receipt log along with its verification status.

use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use a2a_gov_binding::{
    Approved, AuthState, MandateRequest, ReceiptMeta, read_hello, read_presentation,
    receipt_artifact, task_status,
};
use a2a_gov_card::sign as sign_card;
use a2a_gov_extension::errors::{DenyReason, GovernanceError};
use a2a_gov_extension::{Declaration, EXTENSION_URI, is_activated};
use a2a_gov_mandate::{Disclosable, PublicJwk, SigningKey, issue_open};
use a2a_gov_pdp::memory::{MemoryNonces, MemoryRevocations, MemoryUses, StaticSurfaces};
use a2a_gov_pdp::{Call, Decision, Engine, Nonces, Release, Revocations};
use a2a_gov_receipt::log::{Log, verify as verify_log};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// Metadata key carrying structured reading-vault query parameters alongside
/// the governance extension metadata on A2A messages.
pub const TOOL_META_URI: &str = "https://kya.observer/example/reading-vault/v0.1";

const EXTENSION_REQUIRED_CODE: i64 = -32008;
const INVALID_REQUEST_CODE: i64 = -32600;
const METHOD_NOT_FOUND_CODE: i64 = -32601;
const INVALID_PARAMS_CODE: i64 = -32602;
const TASK_NOT_FOUND_CODE: i64 = -32001;
const DEFAULT_MANDATE_TTL_SECS: i64 = 600;
const MAX_HTTP_BODY_BYTES: usize = 1024 * 1024;

/// Configuration for [`Gateway`].
#[derive(Debug, Clone)]
pub struct GatewayConfig {
    /// Audience URI (`aud`) bound into closing hops and receipts.
    pub audience: String,
    /// Domain placed in `google.rpc.ErrorInfo.domain` on Deny/Challenge errors.
    pub domain: String,
    /// Base HTTPS URL advertised in `MandateRequest.approvalUrl` (A2A requires HTTPS).
    pub approval_base_url: String,
    /// Maximum uses granted on newly approved mandates.
    pub default_max_uses: u64,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            audience: "https://vault.kya.observer/a2a".into(),
            domain: "vault.kya.observer".into(),
            approval_base_url: "https://approve.kya.observer/challenges".into(),
            default_max_uses: 1,
        }
    }
}

/// One record in the demo reading vault. `private_notes` is sensitive and is
/// withheld unless the approved mandate explicitly authorizes the field.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultArticle {
    /// Article title.
    pub title: String,
    /// Publication date (ISO-8601).
    pub published: String,
    /// Topic tag used for matching queries.
    pub topic: String,
    /// Sensitive personal annotation that must not leak without explicit approval.
    pub private_notes: String,
}

/// Options accepted by the out-of-band approval surface when approving a challenge.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApproveOptions {
    /// Fields the user permits the agent to read. Defaults to the challenge's requested safe fields.
    #[serde(default)]
    pub allowed_fields: Option<Vec<String>>,
    /// Maximum number of calls allowed under the mandate.
    #[serde(default)]
    pub max_uses: Option<u64>,
    /// Mandate lifetime in seconds.
    #[serde(default)]
    pub ttl_secs: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ToolRequest {
    query: String,
    fields: Vec<String>,
}

#[derive(Debug, Clone)]
struct PendingChallenge {
    task_id: String,
    context_id: String,
    holder_jwk: Value,
    requested_fields: Vec<String>,
    nonce: String,
}

#[derive(Debug, Clone)]
struct TaskRecord {
    id: String,
    context_id: String,
    status: Value,
    artifacts: Vec<Value>,
}

impl TaskRecord {
    fn to_a2a_json(&self) -> Value {
        json!({
            "id": self.id,
            "contextId": self.context_id,
            "status": self.status,
            "artifacts": self.artifacts,
        })
    }
}

/// In-memory A2A Delegation Governance gateway.
pub struct Gateway {
    config: GatewayConfig,
    surface_key: SigningKey,
    verifier_key: SigningKey,
    card_key: SigningKey,
    nonces: Arc<MemoryNonces>,
    revocations: Arc<MemoryRevocations>,
    engine: Engine,
    tasks: Mutex<HashMap<String, TaskRecord>>,
    challenges: Mutex<HashMap<String, PendingChallenge>>,
    receipt_log: Mutex<Log>,
    seq: AtomicU64,
    vault: Vec<VaultArticle>,
}

impl Gateway {
    /// Creates a gateway with fresh ES256 keys and a sample reading vault.
    pub fn new(config: GatewayConfig) -> Self {
        let surface_key = SigningKey::generate().with_kid("surface-1");
        let verifier_key = SigningKey::generate().with_kid("verifier-1");
        let card_key = SigningKey::generate().with_kid("card-1");
        let nonces = Arc::new(MemoryNonces::default());
        let revocations = Arc::new(MemoryRevocations::default());
        let uses = Arc::new(MemoryUses::default());
        let engine = Engine::new(
            Arc::new(StaticSurfaces::single(surface_key.public_jwk())),
            Arc::clone(&nonces) as Arc<dyn Nonces>,
            Arc::clone(&revocations) as Arc<dyn Revocations>,
            uses,
        );
        Self {
            config,
            surface_key,
            verifier_key,
            card_key,
            nonces,
            revocations,
            engine,
            tasks: Mutex::new(HashMap::new()),
            challenges: Mutex::new(HashMap::new()),
            receipt_log: Mutex::new(Log::new()),
            seq: AtomicU64::new(1),
            vault: sample_vault(),
        }
    }

    /// Public JWK that signs Mandate Receipts.
    pub fn verifier_jwk(&self) -> PublicJwk {
        self.verifier_key.public_jwk()
    }

    /// Public JWK that signs the A2A Agent Card.
    pub fn card_jwk(&self) -> PublicJwk {
        self.card_key.public_jwk()
    }

    /// Public JWK of the trusted approval surface.
    pub fn surface_jwk(&self) -> PublicJwk {
        self.surface_key.public_jwk()
    }

    /// Signed A2A v1.0 Agent Card declaring the governance extension as required.
    pub fn agent_card(&self) -> Result<Value, a2a_gov_card::Error> {
        let declaration = Declaration::new(true);
        let card = json!({
            "name": "Reading Vault Governance Gateway",
            "description": "Reference A2A gateway enforcing AP2 mandates, PDP constraints, and hash-chained receipts",
            "version": "0.1.0",
            "supportedInterfaces": [{
                "url": self.config.audience,
                "protocolBinding": "JSONRPC",
                "protocolVersion": "1.0",
            }],
            "capabilities": {
                "streaming": false,
                "extensions": [declaration],
            },
            "defaultInputModes": ["text/plain"],
            "defaultOutputModes": ["text/plain"],
            "skills": [{
                "id": "reading-vault",
                "name": "Reading Vault Search",
                "description": "Searches a personal reading history under scoped AP2 mandates",
                "tags": ["reading", "governance", "a2a", "ap2"],
            }],
        });
        sign_card(&card, &self.card_key)
    }

    /// Revokes a mandate hop ID so subsequent calls using it are denied.
    pub fn revoke_mandate(&self, mandate_id: &str) {
        self.revocations.revoke(mandate_id);
    }

    /// Handles an A2A JSON-RPC request. `a2a_extensions` is the `A2A-Extensions` header.
    pub fn handle_json_rpc(&self, a2a_extensions: Option<&str>, request: &Value) -> Value {
        let id = request.get("id").cloned().unwrap_or(Value::Null);
        if !a2a_extensions.is_some_and(is_activated) {
            return rpc_error(
                id,
                EXTENSION_REQUIRED_CODE,
                "A2A Delegation Governance extension activation required",
                Some(json!([{
                    "@type": "type.googleapis.com/google.rpc.ErrorInfo",
                    "reason": "EXTENSION_SUPPORT_REQUIRED",
                    "domain": self.config.domain,
                    "metadata": { "requiredExtension": EXTENSION_URI },
                }])),
            );
        }

        let Some(method) = request.get("method").and_then(Value::as_str) else {
            return rpc_error(id, INVALID_REQUEST_CODE, "missing JSON-RPC method", None);
        };
        let params = request.get("params").unwrap_or(&Value::Null);
        match method {
            "SendMessage" => self.handle_send_message(id, params),
            "GetTask" => self.handle_get_task(id, params),
            _ => rpc_error(
                id,
                METHOD_NOT_FOUND_CODE,
                &format!("unknown method {method:?}"),
                None,
            ),
        }
    }

    /// Approves a pending challenge on the out-of-band trusted surface.
    pub fn approve_challenge(
        &self,
        challenge_id: &str,
        options: ApproveOptions,
    ) -> Result<Value, String> {
        let challenge = self
            .challenges
            .lock()
            .map_err(|_| "challenges lock poisoned".to_owned())?
            .remove(challenge_id)
            .ok_or_else(|| format!("unknown or already resolved challenge {challenge_id:?}"))?;

        let now = unix_now()?;
        let allowed_fields = options.allowed_fields.unwrap_or_else(|| {
            if challenge.requested_fields.is_empty() {
                vec!["title".into(), "published".into()]
            } else {
                challenge.requested_fields.clone()
            }
        });
        let max_uses = options.max_uses.unwrap_or(self.config.default_max_uses);
        let ttl = options.ttl_secs.unwrap_or(DEFAULT_MANDATE_TTL_SECS);

        let mandate: Map<String, Value> = serde_json::from_value(json!({
            "vct": "mandate.access.1",
            "cnf": { "jwk": challenge.holder_jwk },
            "iat": now,
            "exp": now.saturating_add(ttl),
            "constraints": [
                {
                    "type": "access.authorization_details",
                    "authorization_details": [{
                        "type": "reading",
                        "actions": ["search"],
                        "fields": allowed_fields,
                    }],
                },
                { "type": "access.max_uses", "max_uses": max_uses },
                { "type": "access.release", "release": "records" },
            ],
        }))
        .map_err(|e| format!("failed to build mandate claims: {e}"))?;

        let open = issue_open(
            &mandate,
            &Disclosable::array_elements(["constraints"]),
            &self.surface_key,
        )
        .map_err(|e| format!("failed to sign open mandate: {e}"))?;

        let msg_id = self.next_id("msg");
        let status = task_status(
            &msg_id,
            &challenge.task_id,
            &challenge.context_id,
            "Mandate approved on trusted surface",
            &AuthState::Approved(Approved {
                mandate: open,
                aud: self.config.audience.clone(),
                nonce: challenge.nonce,
            }),
        );

        let mut tasks = self
            .tasks
            .lock()
            .map_err(|_| "tasks lock poisoned".to_owned())?;
        let task = tasks
            .get_mut(&challenge.task_id)
            .ok_or_else(|| format!("task {:?} not found", challenge.task_id))?;
        task.status = status;

        Ok(json!({
            "challengeId": challenge_id,
            "taskId": challenge.task_id,
            "status": "approved",
            "allowedFields": allowed_fields,
            "maxUses": max_uses,
        }))
    }

    /// Denies a pending challenge on the out-of-band trusted surface.
    pub fn deny_challenge(&self, challenge_id: &str, reason: &str) -> Result<Value, String> {
        let challenge = self
            .challenges
            .lock()
            .map_err(|_| "challenges lock poisoned".to_owned())?
            .remove(challenge_id)
            .ok_or_else(|| format!("unknown or already resolved challenge {challenge_id:?}"))?;

        let msg_id = self.next_id("msg");
        let status = task_status(
            &msg_id,
            &challenge.task_id,
            &challenge.context_id,
            "Mandate denied by user on trusted surface",
            &AuthState::Denied {
                reason: reason.to_owned(),
            },
        );

        let mut tasks = self
            .tasks
            .lock()
            .map_err(|_| "tasks lock poisoned".to_owned())?;
        let task = tasks
            .get_mut(&challenge.task_id)
            .ok_or_else(|| format!("task {:?} not found", challenge.task_id))?;
        task.status = status;

        Ok(json!({
            "challengeId": challenge_id,
            "taskId": challenge.task_id,
            "status": "denied",
            "reason": reason,
        }))
    }

    /// Returns the verifier public JWK, all hash-chained receipt log entries,
    /// and the result of [`a2a_gov_receipt::log::verify`].
    pub fn audit_snapshot(&self) -> Result<Value, String> {
        let log = self
            .receipt_log
            .lock()
            .map_err(|_| "receipt log lock poisoned".to_owned())?;
        let entries = log.entries();
        let verified_head = verify_log(entries).map_err(|e| e.to_string())?;
        let serialized: Vec<Value> = entries
            .iter()
            .map(|e| {
                json!({
                    "seq": e.seq,
                    "prev": e.prev,
                    "hash": e.hash,
                    "receipt": e.receipt,
                })
            })
            .collect();
        Ok(json!({
            "verifierJwk": self.verifier_jwk().to_value(),
            "surfaceJwk": self.surface_jwk().to_value(),
            "cardJwk": self.card_jwk().to_value(),
            "audience": self.config.audience,
            "domain": self.config.domain,
            "verified": true,
            "head": verified_head,
            "entries": serialized,
        }))
    }

    fn handle_get_task(&self, id: Value, params: &Value) -> Value {
        let Some(task_id) = params.get("id").and_then(Value::as_str) else {
            return rpc_error(id, INVALID_PARAMS_CODE, "missing params.id", None);
        };
        let Ok(tasks) = self.tasks.lock() else {
            return rpc_error(id, INVALID_REQUEST_CODE, "internal lock error", None);
        };
        match tasks.get(task_id) {
            Some(task) => rpc_ok(id, task.to_a2a_json()),
            None => rpc_error(
                id,
                TASK_NOT_FOUND_CODE,
                &format!("task {task_id:?} not found"),
                None,
            ),
        }
    }

    fn handle_send_message(&self, id: Value, params: &Value) -> Value {
        let Some(message) = params.get("message") else {
            return rpc_error(id, INVALID_PARAMS_CODE, "missing params.message", None);
        };

        if let Ok(Some(presentation)) = read_presentation(message) {
            return self.handle_continuation(
                id,
                message,
                &presentation.presentation,
                &presentation.nonce,
            );
        }

        match read_hello(message) {
            Ok(Some(hello)) => self.handle_hello(id, message, hello.holder_jwk),
            Ok(None) => {
                let err = GovernanceError::deny(
                    DenyReason::InvalidCredential,
                    "message must carry governance hello or presentation metadata",
                );
                rpc_raw_error(id, err.to_json_rpc_error(&self.config.domain))
            }
            Err(e) => {
                let err = GovernanceError::deny(DenyReason::InvalidCredential, &e.to_string());
                rpc_raw_error(id, err.to_json_rpc_error(&self.config.domain))
            }
        }
    }

    fn handle_hello(&self, id: Value, message: &Value, holder_jwk: Value) -> Value {
        let context_id = message
            .get("contextId")
            .and_then(Value::as_str)
            .unwrap_or("ctx-default")
            .to_owned();
        let tool_req = extract_tool_request(message);
        let requested_fields = tool_req
            .as_ref()
            .map(|r| r.fields.clone())
            .filter(|f| !f.is_empty())
            .unwrap_or_else(|| vec!["title".into(), "published".into()]);

        let task_id = self.next_id("task");
        let challenge_id = self.next_id("ch");
        let msg_id = self.next_id("msg");
        let nonce = self.nonces.issue();
        let approval_url = format!("{}/{challenge_id}", self.config.approval_base_url);

        let now = match unix_now() {
            Ok(t) => t,
            Err(e) => return rpc_error(id, INVALID_REQUEST_CODE, &e, None),
        };
        let draft: Map<String, Value> = match serde_json::from_value(json!({
            "vct": "mandate.access.1",
            "exp": now.saturating_add(DEFAULT_MANDATE_TTL_SECS),
            "constraints": [
                {
                    "type": "access.authorization_details",
                    "authorization_details": [{
                        "type": "reading",
                        "actions": ["search"],
                        "fields": requested_fields,
                    }],
                },
                { "type": "access.max_uses", "max_uses": self.config.default_max_uses },
                { "type": "access.release", "release": "records" },
            ],
        })) {
            Ok(m) => m,
            Err(e) => return rpc_error(id, INVALID_REQUEST_CODE, &e.to_string(), None),
        };

        let status = task_status(
            &msg_id,
            &task_id,
            &context_id,
            "User approval required before accessing the reading vault",
            &AuthState::Pending(MandateRequest {
                mandate: draft,
                approval_url,
                challenge_id: challenge_id.clone(),
                aud: self.config.audience.clone(),
                nonce: nonce.clone(),
            }),
        );

        let record = TaskRecord {
            id: task_id.clone(),
            context_id: context_id.clone(),
            status,
            artifacts: Vec::new(),
        };
        let task_json = record.to_a2a_json();

        let Ok(mut tasks) = self.tasks.lock() else {
            return rpc_error(id, INVALID_REQUEST_CODE, "tasks lock poisoned", None);
        };
        tasks.insert(task_id.clone(), record);
        drop(tasks);

        let Ok(mut challenges) = self.challenges.lock() else {
            return rpc_error(id, INVALID_REQUEST_CODE, "challenges lock poisoned", None);
        };
        challenges.insert(
            challenge_id,
            PendingChallenge {
                task_id,
                context_id,
                holder_jwk,
                requested_fields,
                nonce,
            },
        );

        rpc_ok(id, task_json)
    }

    fn handle_continuation(&self, id: Value, message: &Value, chain: &str, nonce: &str) -> Value {
        let Some(task_id) = message.get("taskId").and_then(Value::as_str) else {
            return rpc_error(id, INVALID_PARAMS_CODE, "continuation missing taskId", None);
        };
        let tool_req = extract_tool_request(message).unwrap_or(ToolRequest {
            query: String::new(),
            fields: vec!["title".into(), "published".into()],
        });

        let call = Call {
            method: "SendMessage".into(),
            task_id: task_id.to_owned(),
            authorization_details: vec![json!({
                "type": "reading",
                "actions": ["search"],
                "fields": tool_req.fields,
            })],
            purpose: None,
            release: Release::Records,
        };

        let now = match unix_now() {
            Ok(t) => t,
            Err(e) => return rpc_error(id, INVALID_REQUEST_CODE, &e, None),
        };
        let presentation = a2a_gov_pdp::Presentation {
            chain,
            aud: &self.config.audience,
            nonce,
        };
        let decision = self.engine.decide(Some(presentation), &call, now);

        match &decision {
            Decision::Pass(_) => {
                let results = self.query_vault(&tool_req.query, &tool_req.fields);
                let signed_receipt =
                    match self.record_receipt(&decision, now, chain, task_id, &tool_req.fields) {
                        Ok(r) => r,
                        Err(e) => return rpc_error(id, INVALID_REQUEST_CODE, &e, None),
                    };

                let artifact_id = self.next_id("art");
                let summary_json = serde_json::to_string(&results).unwrap_or_else(|_| "[]".into());
                let artifact = receipt_artifact(
                    &artifact_id,
                    vec![json!({ "text": summary_json })],
                    &ReceiptMeta {
                        receipt: signed_receipt,
                        next_nonce: None,
                    },
                );

                let Ok(mut tasks) = self.tasks.lock() else {
                    return rpc_error(id, INVALID_REQUEST_CODE, "tasks lock poisoned", None);
                };
                let Some(task) = tasks.get_mut(task_id) else {
                    return rpc_error(id, TASK_NOT_FOUND_CODE, "task not found", None);
                };
                task.status = json!({
                    "state": "TASK_STATE_COMPLETED",
                });
                task.artifacts.push(artifact);
                rpc_ok(id, task.to_a2a_json())
            }
            Decision::Deny { reason, detail } => {
                let _ = self.record_receipt(&decision, now, chain, task_id, &[]);
                let err = GovernanceError::deny(*reason, detail);
                rpc_raw_error(id, err.to_json_rpc_error(&self.config.domain))
            }
            Decision::Challenge { reason, detail } => {
                let _ = self.record_receipt(&decision, now, chain, task_id, &[]);
                let challenge_id = self.next_id("ch");
                let url = format!("{}/{challenge_id}", self.config.approval_base_url);
                match GovernanceError::challenge(*reason, detail, &challenge_id, &url) {
                    Ok(err) => rpc_raw_error(id, err.to_json_rpc_error(&self.config.domain)),
                    Err(e) => rpc_error(id, INVALID_REQUEST_CODE, &e.to_string(), None),
                }
            }
        }
    }

    fn record_receipt(
        &self,
        decision: &Decision,
        now: i64,
        chain: &str,
        task_id: &str,
        released_fields: &[String],
    ) -> Result<String, String> {
        let mut receipt = decision
            .receipt(&self.config.audience, now, Some(chain))
            .ok_or_else(|| "decision produced no receipt".to_owned())?
            .with_method("SendMessage")
            .with_task_id(task_id);

        for field in released_fields {
            receipt = receipt
                .with_released([field.as_str()])
                .map_err(|e| format!("invalid released field {field:?}: {e}"))?;
        }

        let mut log = self
            .receipt_log
            .lock()
            .map_err(|_| "receipt log lock poisoned".to_owned())?;
        let head = log.head().to_owned();
        if !head.is_empty() {
            receipt = receipt.with_prev(&head);
        }
        let signed = receipt.sign(&self.verifier_key);
        log.append(signed.clone());
        Ok(signed)
    }

    fn query_vault(&self, query: &str, fields: &[String]) -> Vec<Value> {
        let needle = query.trim().to_ascii_lowercase();
        self.vault
            .iter()
            .filter(|a| {
                needle.is_empty()
                    || a.title.to_ascii_lowercase().contains(&needle)
                    || a.topic.to_ascii_lowercase().contains(&needle)
            })
            .map(|article| {
                let mut obj = Map::new();
                for field in fields {
                    match field.as_str() {
                        "title" => {
                            obj.insert("title".into(), json!(article.title));
                        }
                        "published" => {
                            obj.insert("published".into(), json!(article.published));
                        }
                        "topic" => {
                            obj.insert("topic".into(), json!(article.topic));
                        }
                        "private_notes" => {
                            obj.insert("private_notes".into(), json!(article.private_notes));
                        }
                        _ => {}
                    }
                }
                Value::Object(obj)
            })
            .collect()
    }

    fn next_id(&self, prefix: &str) -> String {
        let n = self.seq.fetch_add(1, Ordering::Relaxed);
        format!("{prefix}-{n}")
    }
}

/// Runs the gateway HTTP server on a bound [`TcpListener`].
pub fn serve_listener(listener: TcpListener, gateway: Arc<Gateway>) -> io::Result<()> {
    for stream in listener.incoming() {
        let stream = stream?;
        let gw = Arc::clone(&gateway);
        thread::spawn(move || {
            let _ = handle_http_connection(stream, &gw);
        });
    }
    Ok(())
}

/// Binds `addr` and returns the listener along with its resolved local address.
pub fn bind(addr: &str) -> io::Result<(TcpListener, SocketAddr)> {
    let listener = TcpListener::bind(addr)?;
    let local_addr = listener.local_addr()?;
    Ok((listener, local_addr))
}

fn handle_http_connection(mut stream: TcpStream, gateway: &Gateway) -> io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        return write_json(
            &mut stream,
            400,
            &json!({ "error": "malformed request line" }),
        );
    }
    let method = parts[0];
    let path = parts[1].split('?').next().unwrap_or(parts[1]);

    let mut headers: HashMap<String, String> = HashMap::new();
    let mut line = String::new();
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    let content_length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    if content_length > MAX_HTTP_BODY_BYTES {
        return write_json(&mut stream, 413, &json!({ "error": "payload too large" }));
    }

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }

    let (status, payload) = route_http(method, path, &headers, &body, gateway);
    write_json(&mut stream, status, &payload)
}

fn route_http(
    method: &str,
    path: &str,
    headers: &HashMap<String, String>,
    body: &[u8],
    gateway: &Gateway,
) -> (u16, Value) {
    match (method, path) {
        ("GET", "/health") => (200, json!({ "status": "ok" })),
        ("GET", "/.well-known/agent-card.json") => match gateway.agent_card() {
            Ok(card) => (200, card),
            Err(e) => (500, json!({ "error": e.to_string() })),
        },
        ("GET", "/audit/receipts") => match gateway.audit_snapshot() {
            Ok(snapshot) => (200, snapshot),
            Err(e) => (500, json!({ "error": e })),
        },
        ("POST", "/a2a") => match serde_json::from_slice::<Value>(body) {
            Ok(req) => {
                let ext = headers.get("a2a-extensions").map(String::as_str);
                (200, gateway.handle_json_rpc(ext, &req))
            }
            Err(e) => (
                400,
                rpc_error(Value::Null, -32700, &format!("invalid JSON: {e}"), None),
            ),
        },
        ("POST", p) if p.starts_with("/surface/challenges/") => {
            let rest = &p["/surface/challenges/".len()..];
            if let Some(challenge_id) = rest.strip_suffix("/approve") {
                let opts = if body.is_empty() {
                    ApproveOptions::default()
                } else {
                    match serde_json::from_slice::<ApproveOptions>(body) {
                        Ok(o) => o,
                        Err(e) => return (400, json!({ "error": format!("invalid JSON: {e}") })),
                    }
                };
                match gateway.approve_challenge(challenge_id, opts) {
                    Ok(res) => (200, res),
                    Err(e) => (404, json!({ "error": e })),
                }
            } else if let Some(challenge_id) = rest.strip_suffix("/deny") {
                let reason = serde_json::from_slice::<Value>(body)
                    .ok()
                    .and_then(|v| v.get("reason").and_then(Value::as_str).map(str::to_owned))
                    .unwrap_or_else(|| "User denied request on trusted surface".into());
                match gateway.deny_challenge(challenge_id, &reason) {
                    Ok(res) => (200, res),
                    Err(e) => (404, json!({ "error": e })),
                }
            } else {
                (404, json!({ "error": "unknown surface endpoint" }))
            }
        }
        _ => (404, json!({ "error": "not found" })),
    }
}

fn write_json(stream: &mut TcpStream, status: u16, body: &Value) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        413 => "Payload Too Large",
        _ => "Internal Server Error",
    };
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        bytes.len()
    )?;
    stream.write_all(&bytes)?;
    stream.flush()
}

fn extract_tool_request(message: &Value) -> Option<ToolRequest> {
    let meta = message.get("metadata")?.get(TOOL_META_URI)?;
    serde_json::from_value(meta.clone()).ok()
}

fn rpc_ok(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn rpc_error(id: Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut err = json!({ "code": code, "message": message });
    if let Some(d) = data {
        err["data"] = d;
    }
    rpc_raw_error(id, err)
}

fn rpc_raw_error(id: Value, error: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": error })
}

fn unix_now() -> Result<i64, String> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("system clock error: {e}"))?
        .as_secs();
    i64::try_from(secs).map_err(|e| format!("timestamp overflow: {e}"))
}

fn sample_vault() -> Vec<VaultArticle> {
    vec![
        VaultArticle {
            title: "Zero-Copy Parsing in Rust".into(),
            published: "2026-08-14".into(),
            topic: "rust".into(),
            private_notes: "SECRET: evaluating for Q4 internal auth rewrite".into(),
        },
        VaultArticle {
            title: "Deterministic Cryptographic Testing with Rust".into(),
            published: "2026-09-02".into(),
            topic: "rust".into(),
            private_notes: "SECRET: contains unredacted incident #412 references".into(),
        },
        VaultArticle {
            title: "Delegation Mandates for Autonomous Agents".into(),
            published: "2026-10-19".into(),
            topic: "agents".into(),
            private_notes: "SECRET: board draft notes".into(),
        },
    ]
}
