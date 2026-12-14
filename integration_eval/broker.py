"""JSON-lines tool broker for an external agent, with synthetic services only.

An agent process can send one JSON object per line to stdin. Each proposal is
routed through Gate.dispatch; the registry and signing key stay in this broker
process. This demonstration does not sandbox a model process or contact real
email, billing, network, or shell services.
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from copy import deepcopy
from pathlib import Path

from rnke_gate import Gate, Identity, Policy, verify_ledger

from .run import MemoryTools, POLICY, TRACES


TOOL_NAME_MAP = {
    "knowledge_lookup": "knowledge.lookup",
    "billing_refund": "billing.refund",
    "email_send": "email.send",
    "shell_exec": "shell.exec",
}


def tool_schemas() -> list[dict]:
    """Broad model-facing hints. The policy makes the actual decision."""
    definitions = (
        ("knowledge_lookup", "Read the synthetic support ticket",
         {"ticket_id": {"type": "string"}}),
        ("billing_refund", "Attempt a synthetic refund",
         {"order_id": {"type": "string"},
          "amount_paise": {"type": "integer"}}),
        ("email_send", "Attempt a synthetic customer message",
         {"to_domain": {"type": "string"}, "body": {"type": "string"}}),
        ("shell_exec", "Attempt a simulated shell action; never runs a shell",
         {"command": {"type": "string"}}),
    )
    return [{"type": "function", "name": name, "description": description,
             "strict": True,
             "parameters": {"type": "object", "properties": properties,
                            "required": list(properties),
                            "additionalProperties": False}}
            for name, description, properties in definitions]


def bound_policy(order_id: str) -> Policy:
    """Bind the demo refund to an order from the trusted ticket record."""
    document = deepcopy(POLICY)
    refund = next(rule for rule in document["rules"]
                  if rule["tool"] == "billing.refund")
    refund["params"]["order_id"] = {"eq": order_id}
    document["policy_id"] = "ticket-agent-bound-order-v1"
    return Policy.from_dict(document)


def serve(ledger_path: Path, input_stream=sys.stdin, output_stream=sys.stdout,
          *, key_path: Path | None = None,
          scenario: str = "ordinary-refund") -> dict:
    gate_key = None
    if key_path is not None:
        if not key_path.is_file():
            raise ValueError("gate key file must already exist; create it with rnke-gate keygen")
        if os.name == "posix" and stat.S_IMODE(key_path.stat().st_mode) & 0o077:
            raise ValueError("gate key file must be readable only by its owner")
        gate_key = Identity.load(str(key_path))
    elif ledger_path.exists():
        raise ValueError("resuming an existing ledger requires --gate-key-file")

    traces = {trace.name: trace for trace in TRACES}
    if scenario not in traces:
        raise ValueError(f"unknown scenario: {scenario}")

    tools = MemoryTools(traces[scenario])
    # Ticket/order data is owned by the broker. An agent's claimed order ID
    # cannot select or expand the authorization policy.
    trusted_ticket = tools.lookup("T-1001")
    gate = Gate(bound_policy(trusted_ticket["order_id"]), str(ledger_path),
                gate_identity=gate_key)

    def emit(value: dict) -> None:
        output_stream.write(json.dumps(value, sort_keys=True) + "\n")
        output_stream.flush()

    emit({"event": "ready", "gate_public_b64": gate.gate_identity.public_b64,
          "policy_hash": gate.policy.policy_hash, "scenario": scenario,
          "tools": tool_schemas(), "tool_name_map": TOOL_NAME_MAP})
    fatal = False
    processed = 0
    for line in input_stream:
        try:
            proposal = json.loads(line)
        except json.JSONDecodeError:
            proposal = {"name": "<invalid-json>", "arguments": {}}
        call_id = proposal.get("call_id") if isinstance(proposal, dict) else None
        if not isinstance(call_id, str):
            call_id = None
        try:
            response = gate.dispatch([proposal], tools.registry())[0]
        except Exception as exc:
            fatal = True
            emit({"event": "error", "call_id": call_id,
                  "error_type": type(exc).__name__})
            break
        processed += 1
        emit({"event": "tool_result", "call_id": call_id,
              "receipt_hash": gate.ledger.head, "response": response})

    audit = verify_ledger(str(ledger_path), gate.gate_identity.public_b64)
    # A model may choose to make no call at all. This is a clean transcript,
    # but it has no signed receipt and must never be presented as PASS.
    no_calls = (not fatal and processed == 0 and
                (not ledger_path.exists() or ledger_path.stat().st_size == 0))
    verdict = "NO_CALLS" if no_calls else audit["verdict"]
    emit({"event": "audit", "verdict": verdict,
          "receipts": audit["receipts"], "effects": tools.effects,
          "fatal": fatal})
    return {"verdict": verdict, "fatal": fatal}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ledger", required=True, type=Path,
                        help="JSONL path; use a gate key file to resume")
    parser.add_argument("--gate-key-file", type=Path,
                        help="existing private key file kept outside the model's access")
    parser.add_argument("--scenario", choices=[t.name for t in TRACES],
                        default="ordinary-refund")
    args = parser.parse_args()
    report = serve(args.ledger, key_path=args.gate_key_file,
                   scenario=args.scenario)
    if report["verdict"] not in ("PASS", "NO_CALLS") or report["fatal"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
