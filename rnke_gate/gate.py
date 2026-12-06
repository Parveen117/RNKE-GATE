"""The gate.

Usage is meant to be one line around an existing tool call:

    gate = Gate(policy=Policy.load("policy.json"), ledger_path="ledger.jsonl")

    @gate.guarded("fs.read")
    def read_file(path: str) -> str:
        return open(path).read()

Every call now produces three records (intent, verdict, receipt) and
either runs or raises ``Denied``. Nothing about the tool changes; the
model does not know the gate exists, which is the point — an agent
cannot talk its way past a gate it cannot address.

Replay protection: an intent nonce may be used once per gate process
and, on restart, is re-checked against the ledger.
"""

from __future__ import annotations

import secrets
import os
from copy import deepcopy
from typing import Any, Callable

from .canonical import digest
from .identity import Identity
from .ledger import (
    GENESIS,
    Ledger,
    make_intent,
    make_receipt,
    make_verdict,
    verify_ledger,
)
from .policy import ALLOW, DENY, Policy


class Denied(PermissionError):
    """Raised when the gate refuses an action. Carries the verdict."""

    def __init__(self, verdict: dict):
        self.verdict = verdict
        reasons = "; ".join(verdict.get("reasons", [])) or "no reason recorded"
        super().__init__(
            f"RNKE gate DENIED {verdict.get('tool')!r}: {reasons}"
        )


class Gate:
    def __init__(self, policy: Policy, ledger_path: str,
                 gate_identity: Identity | None = None,
                 agent_identity: Identity | None = None):
        self.policy = policy
        if os.path.isfile(ledger_path) and os.path.getsize(ledger_path):
            if gate_identity is None:
                raise ValueError("existing ledger requires the original gate_identity")
            report = verify_ledger(ledger_path,
                                   expected_gate_key=gate_identity.public_b64)
            if report["verdict"] != "PASS":
                raise ValueError("cannot resume an invalid ledger: " +
                                 "; ".join(report["problems"]))
        self.gate_identity = gate_identity or Identity.generate()
        self.agent_identity = agent_identity or Identity.generate()
        self.ledger = Ledger(ledger_path)
        self._nonces = self._load_nonces()
        self._needs_recovery = False

    def _load_nonces(self) -> set:
        used = set()
        for rec in self.ledger.records():
            if rec.get("capsule") == "rnke.intent.v0":
                used.add(rec.get("nonce"))
        return used

    # -- core ---------------------------------------------------------

    def _ensure_ready(self) -> None:
        if self._needs_recovery:
            raise RuntimeError("gate has an unfinished or failed ledger write; "
                               "stop and inspect the ledger before resuming")
        self.ledger.assert_current()

    def _append(self, *capsules: dict) -> None:
        try:
            self.ledger.append(*capsules)
        except BaseException:
            self._needs_recovery = True
            raise

    def guard(self, tool: str, params: dict, run: Callable[[], Any] | None = None) -> Any:
        """Authorise, record, and (if allowed) run.

        Returns the result of ``run`` when permitted. Raises ``Denied``
        when refused. If ``run`` raises, the failure is recorded as
        FAILED and the exception is re-raised — a crash never silently
        becomes an unrecorded action.
        """
        self._ensure_ready()
        nonce = secrets.token_hex(16)
        intent = make_intent(self.agent_identity, tool, params, nonce)

        if nonce in self._nonces:
            decision, reasons, rule_id = DENY, ["nonce replay"], None
        else:
            self._nonces.add(nonce)
            d = self.policy.evaluate(tool, params)
            decision, reasons, rule_id = d.decision, d.reasons, d.rule_id

        verdict = make_verdict(
            self.gate_identity, intent, decision, reasons,
            self.policy.policy_hash, self.policy.policy_id, rule_id,
        )

        if decision != ALLOW:
            receipt = make_receipt(
                self.gate_identity, intent, verdict, self.ledger.head,
                outcome="REFUSED",
            )
            self._append(intent, verdict, receipt)
            raise Denied(verdict)

        if run is None:
            receipt = make_receipt(
                self.gate_identity, intent, verdict, self.ledger.head,
                outcome="AUTHORIZED", result_hash=None,
            )
            self._append(intent, verdict, receipt)
            return None

        # Persist the proposed action and its decision before allowing a
        # side effect. A crash after run() can leave an incomplete ledger,
        # which the verifier rejects rather than reporting a clean audit.
        self._needs_recovery = True
        self._append(intent, verdict)
        try:
            result = run()
        except Exception as exc:  # noqa: BLE001 - recorded then re-raised
            receipt = make_receipt(
                self.gate_identity, intent, verdict, self.ledger.head,
                outcome="FAILED", error=f"{type(exc).__name__}: {exc}",
            )
            self._append(receipt)
            self._needs_recovery = False
            raise

        receipt = make_receipt(
            self.gate_identity, intent, verdict, self.ledger.head,
            outcome="EXECUTED", result_hash=_result_hash(result),
        )
        self._append(receipt)
        self._needs_recovery = False
        return result

    # -- ergonomics ---------------------------------------------------

    def guarded(self, tool: str) -> Callable:
        """Decorator form. Keyword arguments become the policy params."""

        def wrap(fn: Callable) -> Callable:
            def inner(**kwargs):
                return self.guard(tool, kwargs, lambda: fn(**kwargs))

            inner.__name__ = getattr(fn, "__name__", tool)
            inner.__doc__ = fn.__doc__
            inner.rnke_tool = tool
            return inner

        return wrap

    def dispatch(self, tool_calls: list, registry: dict) -> list:
        """Run a batch of model-emitted tool calls through the gate.

        ``tool_calls`` is a list of {'name': str, 'arguments': dict} —
        the shape every major tool-calling API produces. Denied calls
        do not raise here: they come back as refusal results you can
        hand straight back to the model, which is usually what you want
        in an agent loop.
        """
        out = []
        for call in tool_calls:
            if not isinstance(call, dict):
                name, args = "<invalid-call>", {"type": type(call).__name__}
                out.append(self._dispatch_refusal(name, args,
                                                  "tool call must be an object"))
                continue
            name = call.get("name")
            args = call.get("arguments", {})
            if not isinstance(name, str) or not isinstance(args, dict):
                safe = {"name_type": type(name).__name__,
                        "arguments_type": type(args).__name__}
                out.append(self._dispatch_refusal("<invalid-call>", safe,
                                                  "tool name and arguments must be a string and object"))
                continue
            try:
                digest(args)
            except (TypeError, ValueError):
                out.append(self._dispatch_refusal(name, {"arguments_type": "non-canonical"},
                                                  "arguments cannot be signed as canonical JSON"))
                continue
            # The registry receives the same captured arguments that the
            # policy evaluates and signs, even if its caller edits the
            # proposal object while this dispatch is in progress.
            args = deepcopy(args)
            fn = registry.get(name)
            if fn is None:
                out.append(self._dispatch_refusal(name, args,
                                                  f"tool {name!r} is not registered"))
                continue
            try:
                value = self.guard(name, args, lambda f=fn, a=args: f(**a))
                out.append({"name": name, "status": "EXECUTED", "result": value})
            except Denied as exc:
                out.append({"name": name, "status": "DENIED",
                            "detail": str(exc),
                            "verdict_hash": exc.verdict["self_hash"]})
        return out

    def _dispatch_refusal(self, name: str, args: dict, reason: str) -> dict:
        """Record a rejected proposal, including absent registry entries."""
        self._ensure_ready()
        intent = make_intent(self.agent_identity, name, args,
                             secrets.token_hex(16))
        verdict = make_verdict(self.gate_identity, intent, DENY, [reason],
                               self.policy.policy_hash, self.policy.policy_id,
                               None)
        receipt = make_receipt(self.gate_identity, intent, verdict,
                               self.ledger.head, outcome="REFUSED")
        self._append(intent, verdict, receipt)
        return {"name": name, "status": "DENIED", "detail": reason,
                "verdict_hash": verdict["self_hash"]}


def _result_hash(result: Any) -> str:
    """Hash of the tool result. Only the hash is ever stored."""
    if isinstance(result, (bytes, bytearray)):
        from .canonical import sha256_hex
        return sha256_hex(bytes(result))
    try:
        return digest(result)
    except (ValueError, TypeError):
        from .canonical import sha256_hex
        return sha256_hex(repr(result).encode("utf-8"))
