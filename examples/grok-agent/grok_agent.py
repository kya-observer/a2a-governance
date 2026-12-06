"""Reference Grok agent wired to an A2A Delegation Governance gateway.

Flow:
1. The user asks Grok a question that requires reading from a governed vault.
2. Grok emits a `function_call` via the xAI Responses API (`/v1/responses`).
3. The agent's governance bridge sends an A2A `hello` carrying the agent's
   P-256 public JWK (`AgentKey`), activating `EXTENSION_URI`.
4. The gateway pauses the task in `TASK_STATE_AUTH_REQUIRED` with a draft
   mandate, `approvalUrl`, `challengeId`, `aud`, and single-use `nonce`.
5. The user approves (or denies) out of band on the trusted surface — outside
   Grok's prompt and context.
6. The agent polls `GetTask`, builds a closing-hop presentation bound to the
   concrete tool call (`continuation`), and resumes the task.
7. The gateway's Rust PDP verifies the chain and constraints, executes the
   tool (or denies overreach), signs a Mandate Receipt, and appends it to the
   hash-chained audit log.
8. The agent cryptographically verifies the receipt (`verify_receipt`) and
   passes only the authorized tool output back to Grok as `function_call_output`.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable
from uuid import uuid4

from a2a.types import a2a_pb2
from google.protobuf import json_format

from a2a_governance import EXTENSION_URI, AgentKey, Challenge, Deny, parse_error, verify_receipt
from a2a_governance.a2a import auth_state, continuation, hello, receipt_meta

TOOL_META_URI = "https://kya.observer/example/reading-vault/v0.1"
DEFAULT_XAI_BASE_URL = "https://api.x.ai/v1"
DEFAULT_GROK_MODEL = "grok-4.7"
VAULT_TOOL_NAME = "search_reading_vault"
# Responses API shape that forces one function. "auto" would let grok-4.7 answer
# without a tool call, which skips the mandate.
REQUIRE_VAULT_TOOL: dict[str, str] = {"type": "function", "name": VAULT_TOOL_NAME}

VAULT_TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "name": VAULT_TOOL_NAME,
        "description": (
            "Search the user's governed reading vault. Always call this tool when asked "
            "about articles the user has read. Valid fields are 'title', 'published', "
            "'topic', and 'private_notes'."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Search topic or keyword (for example 'Rust').",
                },
                "fields": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Exact fields to request (for example ['title', 'published']).",
                },
            },
            "required": ["query", "fields"],
        },
    }
]


class GovernanceDeniedError(RuntimeError):
    """Raised when the user or the gateway PDP refuses a governed call."""

    def __init__(self, reason: str, message: str, *, task_id: str | None = None) -> None:
        super().__init__(f"{reason}: {message}")
        self.reason = reason
        self.message = message
        self.task_id = task_id


@dataclass(frozen=True)
class GovernedToolResult:
    """Outcome of one governed tool execution, including verified receipt metadata."""

    task_id: str
    challenge_id: str
    approval_url: str
    data: list[dict[str, Any]]
    receipt_payload: dict[str, Any]
    audit_head: str
    audit_entries: int


@dataclass
class AgentTurnTrace:
    """Structured record of one Grok turn with its governance trail."""

    answer: str
    model: str
    tool_results: list[GovernedToolResult] = field(default_factory=list)
    denials: list[dict[str, str]] = field(default_factory=list)


ApprovalHandler = Callable[[dict[str, Any], str], dict[str, Any]]


def _http_json(
    method: str,
    url: str,
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 30.0,
) -> dict[str, Any]:
    req_headers = {"Accept": "application/json", "User-Agent": "a2a-governance-grok-agent/0.1"}
    if headers:
        req_headers.update(headers)
    data: bytes | None = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code} from {url}: {body}") from exc


class GrokClient:
    """Minimal HTTP client for xAI's Responses API (`POST /v1/responses`)."""

    def __init__(
        self,
        api_key: str,
        *,
        model: str = DEFAULT_GROK_MODEL,
        base_url: str = DEFAULT_XAI_BASE_URL,
        timeout: float = 180.0,
    ) -> None:
        self.api_key = api_key
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def create_response(
        self,
        *,
        input_items: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        previous_response_id: str | None = None,
        tool_choice: str | dict[str, str] = "auto",
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "model": self.model,
            "input": input_items,
            "tools": tools,
            "tool_choice": tool_choice,
            # grok-4.7 defaults to high; low is the documented setting for tool calls.
            "reasoning": {"effort": "low"},
        }
        if previous_response_id:
            body["previous_response_id"] = previous_response_id
        return _http_json(
            "POST",
            f"{self.base_url}/responses",
            payload=body,
            headers={"Authorization": f"Bearer {self.api_key}"},
            timeout=self.timeout,
        )


def extract_response_text(response: dict[str, Any]) -> str:
    """Extracts assistant text from an xAI Responses API payload."""
    if isinstance(response.get("output_text"), str) and response["output_text"]:
        return response["output_text"]
    chunks: list[str] = []
    for item in response.get("output", []):
        if item.get("type") == "message":
            for part in item.get("content", []):
                if part.get("type") in ("output_text", "text") and isinstance(part.get("text"), str):
                    chunks.append(part["text"])
    return "\n".join(chunks).strip()


def extract_function_calls(response: dict[str, Any]) -> list[dict[str, Any]]:
    """Returns all `function_call` items emitted by Grok in `response.output`."""
    return [item for item in response.get("output", []) if item.get("type") == "function_call"]


class GovernanceA2AClient:
    """Agent-side client for the Rust A2A Delegation Governance gateway."""

    def __init__(self, gateway_url: str, key: AgentKey | None = None) -> None:
        self.gateway_url = gateway_url.rstrip("/")
        self.key = key or AgentKey.generate(kid="grok-agent-1")
        self._rpc_id = 0

    def agent_card(self) -> dict[str, Any]:
        return _http_json("GET", f"{self.gateway_url}/.well-known/agent-card.json")

    def audit_receipts(self) -> dict[str, Any]:
        return _http_json("GET", f"{self.gateway_url}/audit/receipts")

    def rpc(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        self._rpc_id += 1
        return _http_json(
            "POST",
            f"{self.gateway_url}/a2a",
            payload={"jsonrpc": "2.0", "id": self._rpc_id, "method": method, "params": params},
            headers={"A2A-Extensions": EXTENSION_URI},
        )

    def approve_on_surface(
        self,
        challenge_id: str,
        *,
        allowed_fields: list[str] | None = None,
        max_uses: int | None = None,
    ) -> dict[str, Any]:
        opts: dict[str, Any] = {}
        if allowed_fields is not None:
            opts["allowedFields"] = allowed_fields
        if max_uses is not None:
            opts["maxUses"] = max_uses
        return _http_json(
            "POST",
            f"{self.gateway_url}/surface/challenges/{challenge_id}/approve",
            payload=opts,
        )

    def deny_on_surface(self, challenge_id: str, reason: str = "User declined") -> dict[str, Any]:
        return _http_json(
            "POST",
            f"{self.gateway_url}/surface/challenges/{challenge_id}/deny",
            payload={"reason": reason},
        )

    def search_reading_vault(
        self,
        query: str,
        fields: list[str],
        *,
        approval_handler: ApprovalHandler,
        context_id: str | None = None,
        presentation_fields: list[str] | None = None,
    ) -> GovernedToolResult:
        """Runs the full A2A governance flow for one reading-vault query.

        `presentation_fields` defaults to `fields`; overriding it lets tests
        simulate an agent or prompt-injected LLM requesting wider fields than
        initially asked for on `hello`.
        """
        ctx = context_id or f"ctx-{uuid4().hex[:8]}"
        audit_before = self.audit_receipts()
        domain: str = audit_before["domain"]
        verifier_jwk: dict[str, Any] = audit_before["verifierJwk"]

        # 1. Hello: offer the agent's P-256 key and activate the governance extension.
        hello_pb = hello(self.key, f"Search reading vault for {query!r}", context_id=ctx)
        hello_dict = json_format.MessageToDict(hello_pb)
        hello_dict.setdefault("metadata", {})[TOOL_META_URI] = {
            "query": query,
            "fields": fields,
        }

        resp = self.rpc("SendMessage", {"message": hello_dict})
        self._raise_if_rpc_error(resp, domain)

        task = json_format.ParseDict(resp["result"], a2a_pb2.Task())
        pending = auth_state(task)
        if not pending or pending.get("state") != "pending":
            raise RuntimeError(f"Expected TASK_STATE_AUTH_REQUIRED pending state, got {pending!r}")

        challenge_id = pending["challengeId"]
        approval_url = pending["approvalUrl"]

        # 2. Out-of-band approval on the trusted surface (outside Grok's context).
        approval_handler(pending, self.gateway_url)

        # 3. Poll GetTask for the surface decision.
        polled = self.rpc("GetTask", {"id": task.id})
        self._raise_if_rpc_error(polled, domain)
        task = json_format.ParseDict(polled["result"], a2a_pb2.Task())
        state = auth_state(task)
        if not state:
            raise RuntimeError("Task status missing governance state after approval")
        if state.get("state") == "denied":
            raise GovernanceDeniedError(
                "USER_DENIED",
                state.get("reason", "Denied on trusted surface"),
                task_id=task.id,
            )
        if state.get("state") != "approved":
            raise RuntimeError(f"Task not approved yet: {state!r}")

        # 4. Build closing-hop presentation bound to this concrete call + nonce + aud.
        actual_fields = presentation_fields if presentation_fields is not None else fields
        closed = {
            "vct": "mandate.access.1",
            "method": "SendMessage",
            "task_id": task.id,
            "authorization_details": [
                {
                    "type": "reading",
                    "actions": ["search"],
                    "fields": actual_fields,
                }
            ],
        }
        cont_pb = continuation(task, self.key, closed, "Continuing with approved AP2 mandate")
        cont_dict = json_format.MessageToDict(cont_pb)
        cont_dict.setdefault("metadata", {})[TOOL_META_URI] = {
            "query": query,
            "fields": actual_fields,
        }
        presented_chain: str = cont_dict["metadata"][EXTENSION_URI]["presentation"]

        # 5. Resume the task; the gateway PDP verifies the chain and executes the call.
        resumed = self.rpc("SendMessage", {"message": cont_dict})
        self._raise_if_rpc_error(resumed, domain, task_id=task.id)

        completed_task = json_format.ParseDict(resumed["result"], a2a_pb2.Task())
        meta = receipt_meta(completed_task)
        if not meta or "receipt" not in meta:
            raise RuntimeError("Completed task artifact missing Mandate Receipt")

        # 6. Cryptographically verify the receipt against the verifier's public JWK and chain.
        receipt_payload = verify_receipt(meta["receipt"], verifier_jwk, presented_chain)
        if receipt_payload.get("status") != "Success":
            raise RuntimeError(f"Expected Success receipt, got {receipt_payload!r}")

        audit_after = self.audit_receipts()
        if not audit_after.get("verified"):
            raise RuntimeError("Gateway receipt audit log failed integrity verification")

        raw_text = completed_task.artifacts[0].parts[0].text
        data = json.loads(raw_text)
        return GovernedToolResult(
            task_id=completed_task.id,
            challenge_id=challenge_id,
            approval_url=approval_url,
            data=data,
            receipt_payload=receipt_payload,
            audit_head=audit_after["head"],
            audit_entries=len(audit_after["entries"]),
        )

    @staticmethod
    def _raise_if_rpc_error(
        resp: dict[str, Any], domain: str, *, task_id: str | None = None
    ) -> None:
        if "error" not in resp:
            return
        parsed = parse_error(resp["error"], domain)
        if isinstance(parsed, Deny):
            raise GovernanceDeniedError(parsed.reason, parsed.message, task_id=task_id)
        if isinstance(parsed, Challenge):
            raise GovernanceDeniedError(parsed.reason, parsed.message, task_id=task_id)
        raise RuntimeError(f"A2A JSON-RPC error: {resp['error']}")


def run_grok_governed_turn(
    prompt: str,
    *,
    grok: GrokClient,
    governance: GovernanceA2AClient,
    approval_handler: ApprovalHandler,
    max_rounds: int = 4,
    override_presentation_fields: list[str] | None = None,
) -> AgentTurnTrace:
    """Runs a Grok tool-calling turn where every vault lookup requires an AP2 mandate."""
    trace = AgentTurnTrace(answer="", model=grok.model)
    response = grok.create_response(
        input_items=[
            {
                "role": "system",
                "content": (
                    "You are a helpful assistant with access to a governed reading vault. "
                    "Use `search_reading_vault` to answer questions about the user's reading "
                    "history, requesting only the minimal fields needed. If access is denied, "
                    "explain clearly that authorization was refused."
                ),
            },
            {"role": "user", "content": prompt},
        ],
        tools=VAULT_TOOLS,
        tool_choice=REQUIRE_VAULT_TOOL,
    )

    for _ in range(max_rounds):
        calls = extract_function_calls(response)
        if not calls:
            trace.answer = extract_response_text(response)
            return trace

        outputs: list[dict[str, Any]] = []
        for call in calls:
            name = call.get("name")
            call_id = call.get("call_id", "")
            raw_args = call.get("arguments", "{}")
            args = json.loads(raw_args) if isinstance(raw_args, str) else raw_args

            if name != VAULT_TOOL_NAME:
                outputs.append(
                    {
                        "type": "function_call_output",
                        "call_id": call_id,
                        "output": json.dumps({"error": f"Unknown tool: {name}"}),
                    }
                )
                continue

            query = str(args.get("query", ""))
            fields = [str(f) for f in args.get("fields", ["title", "published"])]
            try:
                result = governance.search_reading_vault(
                    query,
                    fields,
                    approval_handler=approval_handler,
                    presentation_fields=override_presentation_fields,
                )
                trace.tool_results.append(result)
                tool_payload = {
                    "status": "authorized",
                    "results": result.data,
                    "mandate_id": result.receipt_payload.get("mandate_id"),
                    "released_fields": result.receipt_payload.get("released", []),
                }
            except GovernanceDeniedError as denied:
                trace.denials.append({"reason": denied.reason, "message": denied.message})
                tool_payload = {
                    "status": "denied",
                    "reason": denied.reason,
                    "message": denied.message,
                }

            outputs.append(
                {
                    "type": "function_call_output",
                    "call_id": call_id,
                    "output": json.dumps(tool_payload),
                }
            )

        response = grok.create_response(
            input_items=outputs,
            tools=VAULT_TOOLS,
            previous_response_id=response.get("id"),
        )

    trace.answer = extract_response_text(response)
    return trace


def spawn_gateway(repo_root: Path) -> tuple[subprocess.Popen[str], dict[str, Any]]:
    """Starts the Rust `a2a-gov-grok-gateway` binary on an ephemeral localhost port."""
    target_dir = Path(os.getenv("CARGO_TARGET_DIR", str(repo_root / "target")))
    binary = target_dir / "debug" / "a2a-gov-grok-gateway"
    cmd = [str(binary), "--bind", "127.0.0.1:0"] if binary.exists() else [
        "cargo",
        "run",
        "-q",
        "-p",
        "a2a-gov-grok-gateway",
        "--",
        "--bind",
        "127.0.0.1:0",
    ]
    proc = subprocess.Popen(
        cmd,
        cwd=repo_root,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc.stdout is not None
    startup_line = proc.stdout.readline().strip()
    if not startup_line:
        err = proc.stderr.read() if proc.stderr else ""
        proc.terminate()
        raise RuntimeError(f"Gateway failed to start: {err}")
    return proc, json.loads(startup_line)


def interactive_surface_approval(pending: dict[str, Any], gateway_url: str) -> dict[str, Any]:
    """Prompts a human operator out of band to approve or deny the draft mandate."""
    challenge_id = pending["challengeId"]
    print("\n=== Out-of-Band Trusted Approval Surface ===", file=sys.stderr)
    print(f"Challenge ID : {challenge_id}", file=sys.stderr)
    print(f"Approval URL : {pending['approvalUrl']}", file=sys.stderr)
    print(
        f"Draft Mandate: {json.dumps(pending['mandateRequest'], indent=2)}",
        file=sys.stderr,
    )
    choice = input("Approve this mandate? [y/N]: ").strip().lower()
    if choice in ("y", "yes"):
        return _http_json(
            "POST",
            f"{gateway_url}/surface/challenges/{challenge_id}/approve",
            payload={},
        )
    return _http_json(
        "POST",
        f"{gateway_url}/surface/challenges/{challenge_id}/deny",
        payload={"reason": "Operator declined on trusted surface"},
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run a Grok agent behind the A2A Delegation Governance gateway."
    )
    parser.add_argument(
        "--prompt",
        default="What articles have I read about Rust? List their titles and publication dates.",
        help="User prompt sent to Grok.",
    )
    parser.add_argument(
        "--model",
        default=os.getenv("GROK_MODEL", DEFAULT_GROK_MODEL),
        help=f"xAI model ID (default: {DEFAULT_GROK_MODEL}).",
    )
    parser.add_argument(
        "--gateway-url",
        default=None,
        help="Existing gateway base URL. If omitted, spawns the local Rust gateway.",
    )
    parser.add_argument(
        "--auto-approve",
        action="store_true",
        help="Automatically approve on the trusted surface (for non-interactive demos).",
    )
    args = parser.parse_args()

    api_key = os.getenv("XAI_API_KEY")
    if not api_key:
        print("Error: set XAI_API_KEY in your environment to call the live Grok API.", file=sys.stderr)
        return 2

    repo_root = Path(__file__).resolve().parents[2]
    proc: subprocess.Popen[str] | None = None
    try:
        if args.gateway_url:
            gateway_url = args.gateway_url
        else:
            proc, info = spawn_gateway(repo_root)
            gateway_url = info["url"]

        gov = GovernanceA2AClient(gateway_url)
        grok = GrokClient(
            api_key,
            model=args.model,
            base_url=os.getenv("XAI_BASE_URL", DEFAULT_XAI_BASE_URL),
        )

        def handler(pending: dict[str, Any], url: str) -> dict[str, Any]:
            if args.auto_approve:
                return gov.approve_on_surface(pending["challengeId"])
            return interactive_surface_approval(pending, url)

        trace = run_grok_governed_turn(
            args.prompt,
            grok=grok,
            governance=gov,
            approval_handler=handler,
        )
        print(trace.answer)
        if trace.tool_results:
            r = trace.tool_results[-1]
            print(
                f"\n[a2a-governance] task={r.task_id} mandate={r.receipt_payload.get('mandate_id')} "
                f"released={r.receipt_payload.get('released')} log_entries={r.audit_entries} "
                f"log_head={r.audit_head[:16]}...",
                file=sys.stderr,
            )
        return 0
    finally:
        if proc is not None:
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == "__main__":
    raise SystemExit(main())
