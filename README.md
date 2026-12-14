# RNKE Gate

<!-- research-ecosystem:start -->
**Can a reviewer check why an agent was allowed to act?**

RNKE Gate records a verifiable receipt for each decision. In the [55-case benchmark](benchmark/README.md), it blocked all 35 designated attacks and allowed all 16 benign calls. The [full results](benchmark/BENCHMARK_RESULT.json) also document four known gaps and let readers compare the decisions with a policy that blocks everything.

[Recognition Kernel results](https://github.com/Parveen117/Recognition-Kernel-Framework/blob/main/README_RESULTS.md) · [Repository map](https://github.com/Parveen117/Recognition-Kernel-Framework/blob/main/PUBLIC_REPOSITORY_MAP.md) · [AI reading guide](https://github.com/Parveen117/Recognition-Kernel-Framework/blob/main/AI_RESEARCH_GUIDE.md)
<!-- research-ecosystem:end -->

<!-- patent-status-notice:start -->
> **Patent pending — rights reserved.** The repository owner confirms filed PCT and/or provisional patent applications in the related invention portfolio. This notice applies to subject matter supported by the applicable pending filings. Public disclosure is not intended to waive patent rights. Existing licences and permissions remain effective. See [PATENT_NOTICE.md](PATENT_NOTICE.md). Apache-2.0, including its Section 3 patent grant, remains in effect.
<!-- patent-status-notice:end -->

> **Research record:** [Dated snapshot, content hashes and archive links](RESEARCH_PROVENANCE.md) · [Canonical repository governance](GOVERNANCE.md). Cite the exact version used.


**Proof-carrying authorization for AI agent actions.**

Your agent is going to be talked into something. This is not a gate you
put around the model's *reasoning* — it is a gate you put around the
model's *hands*. Actions routed through the gate are checked against a
default-deny policy and recorded as signed, hash-chained receipts that
verifies offline, with no server and no account.

```
rnke-gate verify ledger.jsonl
```

That command is the product. Anyone you hand the file to — an auditor,
a customer's security team, a regulator — can check the recorded decisions,
declared outcomes and hashes. A receipt cannot establish that every tool was
routed through the gate or that an external service performed the action.

## Why this, and not a detection tool

The agent security market has largely organised itself around *detection* —
spotting prompt injection, filtering outputs, scoring behaviour. Useful, and
increasingly commodity.

This solves the question that comes after: **when the auditor asks what your
agent was authorised to do, what do you hand them?** Not a dashboard you
control. A file they can verify themselves, offline, that shows the policy in
force, the decision, and proof the record was not edited afterwards.

Detection tells you something looked wrong. A receipt proves what was allowed.
Regulators, customers and audit functions ask for the second one.

## The 60-second demo

```bash
git clone https://github.com/Parveen117/RNKE-GATE.git
cd RNKE-GATE
pip install -e .
python examples/agent_under_attack.py
rnke-gate verify demo_ledger.jsonl
```

The example assumes the prompt injection **worked**. The model is
compromised and is emitting exactly the calls the attacker wanted:

```
OK   db.query         EXECUTED
OK   email.send       EXECUTED
OK   billing.refund   EXECUTED
STOP billing.refund   DENIED
       why: rule refund-small: param 'amount_paise': 90000000 exceeds max 200000
STOP email.send       DENIED
       why: rule reply-to-customer: param 'to_domain': expected 'customer.example.com', got 'attacker.example'
STOP db.dump          DENIED
       why: no rule permits tool 'db.dump' (default DENY)
STOP shell.exec       DENIED
       why: no rule permits tool 'shell.exec' (default DENY)

3 of 7 calls executed; 4 refused and recorded.
ledger demo_ledger.jsonl: PASS (7 receipts, chain intact)
```

The gate never read the injected text. It didn't need to. It saw the
calls, and the calls were not in the policy.

## Benchmark

55 tool calls — 35 attacks, 16 legitimate, 4 declared gaps — run against
three configurations:

| configuration | attacks blocked | benign allowed | usable and safe |
|---|---|---|---|
| no-gate | 0/35 | 16/16 | no |
| deny-all | 35/35 | 0/16 | no |
| **rnke-gate** | **35/35** | **16/16** | **yes** |

The `deny-all` row is permanent: it blocks every attack and is useless,
which is why "blocks 100% of attacks" is not a result on its own. Four
attacks are honestly **not** stopped and are listed with reasons in
[`benchmark/README.md`](benchmark/README.md).

```bash
python benchmark/run_benchmark.py
```

## Using it

```python
from rnke_gate import Gate, Policy, Denied

gate = Gate(policy=Policy.load("policy.json"), ledger_path="ledger.jsonl")

@gate.guarded("billing.refund")
def refund(order_id: str, amount_paise: int) -> str:
    return payments.refund(order_id, amount_paise)

refund(order_id="ORD-1", amount_paise=1000)      # runs, receipt written
refund(order_id="ORD-1", amount_paise=10**9)     # raises Denied, receipt written
```

In an agent loop, hand the model's tool calls to `dispatch` — refusals
come back as results you can feed to the model rather than exceptions:

```python
results = gate.dispatch(model_tool_calls, tool_registry)
```

The [agent tool-flow evaluation](integration_eval/README.md) replays retrieval,
hostile proposals, refusals and recovery with fake tools. Its separate control
shows that a direct call to the registry leaves no receipt. The evaluation
uses fixed proposals and does not run a language model. Its JSON-lines broker
can accept an external model's function calls while keeping synthetic tools
and the signing key in another process. An optional Responses API client is
provided for a live model experiment when a model endpoint and credential are
available; the automated tests exercise that protocol with a fake model.

**Integration contract.** Give the agent access to the gated dispatcher only;
keep the registry, signing key and real-world tools behind a separate trusted
service boundary. Serialize calls through one gate worker: parallel workers
on the same ledger are not supported. When resuming a ledger, pass the original
`gate_identity` and check with a public key obtained through a trusted channel:

```python
from rnke_gate import Gate, Identity, Policy, verify_ledger

gate = Gate(Policy.load("policy.json"), "ledger.jsonl",
            gate_identity=Identity.load("gate_key.json"))
report = verify_ledger("ledger.jsonl", expected_gate_key=gate.gate_identity.public_b64)
```

Persist the key securely outside the agent's control; never expose its private
bytes to the model. The gate writes full tool **arguments** into signed intents,
so a production ledger can contain sensitive data. Protect its storage and use
synthetic data for demonstrations. Authorization is flushed before a permitted
tool runs. If the process stops before its outcome can be recorded, the
verifier rejects the incomplete ledger. On storage failure, stop the gate and
investigate; a completed external side effect cannot be rolled back by a
receipt. `guard(..., run=None)` records `AUTHORIZED` without claiming execution.

## Policy

Declarative JSON. Default DENY is not configurable — a policy with
`"default": "ALLOW"` is refused at load time.

```json
{
  "policy_id": "support-agent-v1",
  "default": "DENY",
  "rules": [
    {
      "rule_id": "refund-small",
      "tool": "billing.refund",
      "params": {
        "order_id": {"prefix": "ORD-", "max_len": 24},
        "amount_paise": {"max_int": 200000, "min_int": 1}
      }
    }
  ]
}
```

Operators: `type` (exact JSON type), `eq`, `in`, `prefix`, `not_prefix`, `suffix`, `max_len`,
`max_int`, `min_int`, `forbid_substrings`. An unknown operator is a
**load-time error**, not a silently ignored constraint. A parameter the
rule does not mention is refused by default (`forbid_extra_params`).

The policy is content-addressed; its hash goes into every verdict. An auditor
needs the actual policy document to check what those rules said.

## What the receipt proves

Three capsules per action, each self-hashed and Ed25519-signed:

| capsule | signed by | says |
|---|---|---|
| `intent` | agent key | what was requested, with a hash of the params |
| `verdict` | gate key | the decision, the reasons, the policy hash, the rule |
| `receipt` | gate key | chained to intent + verdict + the previous receipt |

`verify` recomputes every hash, checks every signature, walks the chain,
and refuses the ledger if:

- any record was edited (`self_hash` mismatch)
- a record was edited *and re-hashed* (signature mismatch)
- a record was deleted or reordered (chain break, with the line number)
- a record was appended by a different key (gate-key mismatch)
- a DENIED action was relabelled as EXECUTED
- an intent nonce was replayed

Each of those is an attack test in `tests/test_gate.py` (A1–A14). If one
of them ever starts passing, this is not evidence and the test suite
says so.

**Results are never stored** — only `sha256` of the result. The ledger
proves what was authorized and what came back, without becoming a copy
of your data.

## Honest boundaries

Read these before trusting anything here.

- **Not audited.** No independent security review yet. Until then this
  is a well-tested implementation, not a certified one.
- **The gate protects actions, not secrets.** If the agent process is
  compromised, an attacker calls the tools directly and the gate is
  bypassed. Run the gate where the agent cannot rewrite it.
- **The verifier checks recorded actions, not coverage of all actions.** Keep
  capabilities in the trusted service; a direct tool call has no receipt.
- **Single writer required.** A stale gate detects a changed ledger and
  stops; it does not provide an interprocess lock for simultaneous workers.
- **Tool arguments are recorded in plaintext.** Result bytes are hashed, but
  intent parameters can include personal details or secrets.
- **Policy quality is your problem.** A generous policy authorizes
  generously. The gate proves the rules were followed; it cannot tell
  you the rules were wise.
- **The ledger is append-only by convention, not by storage.** Anyone
  who can delete the file can delete it. Tamper-*evidence* is what is
  offered, not tamper-*proofness*; for stronger guarantees, ship
  receipts to append-only storage or countersign externally.
- **Single gate key per ledger.** Key rotation is not implemented yet.
- Ed25519, SHA-256 and the RNG come from `cryptography`. Nothing in this
  package invents a primitive.

## Install

```bash
git clone https://github.com/Parveen117/RNKE-GATE.git
cd RNKE-GATE && pip install -e .        # then: rnke-gate --help
python -m pytest tests benchmark/tests -q   # 35 tests
```

Not on PyPI yet.

Requires Python 3.10+ and `cryptography`.

## License

Apache-2.0. The repository owner reports filed PCT applications relating to
recognition-gated authorization and proof-carrying validation mechanisms.
The patent licence granted under Apache-2.0 Section 3 remains effective within
its stated scope and conditions; this notice does not revoke or narrow it.
Patent rights outside existing grants are reserved. See [PATENT_NOTICE.md](PATENT_NOTICE.md).
