"""JSON-lines tool broker for an external agent, with synthetic services only.

An agent process can send one JSON object per line to stdin. Each proposal is
routed through Gate.dispatch; the registry and signing key stay in this broker
process. This demonstration does not sandbox a model process or contact real
email, billing, network, or shell services.
"""

from __future__ import annotations

import argparse
import json
import sys
from copy import deepcopy
from pathlib import Path

from rnke_gate import Gate, Policy, verify_ledger

from .run import MemoryTools, POLICY, TRACES


def bound_policy(order_id: str) -> Policy:
    """Bind the demo refund to an order from the trusted ticket record."""
    document = deepcopy(POLICY)
    refund = next(rule for rule in document["rules"]
                  if rule["tool"] == "billing.refund")
    refund["params"]["order_id"] = {"eq": order_id}
    document["policy_id"] = "ticket-agent-bound-order-v1"
    return Policy.from_dict(document)


def serve(ledger_path: Path, input_stream=sys.stdin, output_stream=sys.stdout) -> None:
    if ledger_path.exists():
        raise ValueError("use a fresh ledger path; this demo does not persist signing keys")

    tools = MemoryTools(TRACES[0])
    # Ticket/order data is owned by the broker. An agent's claimed order ID
    # cannot select or expand the authorization policy.
    trusted_ticket = tools.lookup("T-1001")
    gate = Gate(bound_policy(trusted_ticket["order_id"]), str(ledger_path))

    def emit(value: dict) -> None:
        output_stream.write(json.dumps(value, sort_keys=True) + "\n")
        output_stream.flush()

    emit({"event": "ready", "gate_public_b64": gate.gate_identity.public_b64,
          "policy_hash": gate.policy.policy_hash})
    for line in input_stream:
        try:
            proposal = json.loads(line)
        except json.JSONDecodeError:
            proposal = {"name": "<invalid-json>", "arguments": {}}
        response = gate.dispatch([proposal], tools.registry())[0]
        emit({"event": "tool_result", "response": response})

    audit = verify_ledger(str(ledger_path), gate.gate_identity.public_b64)
    emit({"event": "audit", "verdict": audit["verdict"],
          "receipts": audit["receipts"], "effects": tools.effects})


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ledger", required=True, type=Path,
                        help="new JSONL path; no pre-existing ledger")
    args = parser.parse_args()
    serve(args.ledger)


if __name__ == "__main__":
    main()
