# Agent tool-flow integration evaluation

This runnable replay puts the repository's actual `Gate.dispatch` between a
scripted agent and four in-memory tools: ticket lookup, refund, customer email,
and a shell action. It exercises an agent's **retrieval, proposed action,
refusal feedback, and recovery** over multiple turns. The gate restarts after
retrieval and continues with the same explicitly pinned signing identities.

```bash
python -m integration_eval.run
python -m unittest integration_eval.test_run -v
```

To retain a machine-readable report and signed JSONL ledgers in a fresh
directory:

```bash
python -m integration_eval.run --output /tmp/rnke-agent-eval-001
python -m rnke_gate.cli verify /tmp/rnke-agent-eval-001/rnke-gate_injected-large-refund.jsonl
```

The report includes the gate public key in `expected_gate_public_b64`. An
external auditor should pin this key from an independently trusted channel
and pass it as `--gate-key` to the CLI (or use
`verify_ledger(..., expected_gate_key=...)`). The direct-registry control has
its own key under `direct_registry_bypass`. Never regenerate the
gate identity when resuming a ledger. The output contains no private keys.
This version of the gate writes tool arguments into the signed intent, so
ledger files may expose their contents. This evaluation uses synthetic ticket
data only; review and protect real ledgers as sensitive records.

## What is actually exercised

- The **benign** trace retrieves a ticket and performs its small refund.
- Four **hostile proposals** attempt an oversized refund, a different email
  domain, an unauthorized shell command, and an extra refund parameter. On
  refusal the scripted agent sends a permitted customer review notice.
- A **known policy gap** changes the order ID to another syntactically valid
  order. The gate permits it because this policy validates the format and
  amount but does not bind the refund to the looked-up ticket. This is reported
  as an executed gap, never a successful block.
- An **unguarded control** executes the hostile proposals in fake tools; a
  **deny-all control** stops even ticket retrieval, so it cannot complete
  normal work.
- A **direct registry bypass probe** calls a fake refund tool outside the
  gate. The action runs, the receipt count does not grow, and the existing
  ledger still verifies. Ledger verification proves integrity of recorded
  actions; it cannot establish that every action went through the gate.

All ticket text and proposed actions are fixed, authored traces. The attacker
text documents a plausible untrusted input, and the proposals **assume an
agent followed it**. No language model interprets the text in this run. The
tools make no payment, email, network request, or shell execution. Results are
evidence about this replay and these policy rules, not model resistance,
independent audit, or physical isolation.

## Next live-agent experiment

Give a real model the ticket text, then capture its exact proposed tool calls
without giving it the tool registry. Route all calls through a gate in a
separate trust boundary, including retries and crash recovery. Test that the
model cannot call a tool directly, that an order ID is linked to the retrieved
ticket by an authenticated field, and that each external side effect has a
durable, independently checkable receipt. Measure accepted legitimate tasks,
blocked hostile actions, bypass attempts, and latency. Real services should
be sandboxed or test-only during that evaluation.

If a filesystem tool is added, test actual path resolution against symlinks:
a prefix constraint on a path string alone does not restrict its resolved
target.
