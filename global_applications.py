"""Offline worked examples for the 15 challenges in the public IEL README.

Python 3.12, standard library. The examples are synthetic. Every number and
tolerance belongs to a fixture. None is an operational decision threshold.
"""
import hashlib
import json
import math
from pathlib import Path

CHECK_CORE = False
CORE_SHA256 = "7e645c72f554d9c3e77cac8496987429430f530ec936071c4758db865c050c5c"
EXPECTED = "76b9913291e2743a9daf37241830673d8f43be2b6d90e03dbc9eea35ca1207e5"

# (challenge, question, relation, input, observation, expected flag)
# The first input is varied for the counterexample. A flag means review.
# Reproduction guide at https://github.com/Parveen117/IEL-Information-Entropy-Ledger/blob/main/GLOBAL_APPLICATIONS.md
CASES = (
    ("Climate", "Storm forecast vs observed occurrence", "match", (1, 0), 1, True),
    ("Climate", "Model spread in tenths of a degree", "spread", (14, 17, 3), 3, False),
    ("Food supply", "Cold-chain excursion minutes", "above", (18, 12), 6, True),
    ("Food supply", "Assay sample linked to batch", "match", ("B7", "B7"), 0, False),
    ("Power grid", "Fault warning vs later outage", "match", (0, 1), 1, True),
    ("Power grid", "Battery capacity loss in Wh", "drop", (100, 92, 10), 8, False),
    ("Food security", "Crop forecast error in tonnes", "error", (90, 72, 12), 18, True),
    ("Food security", "Inventory after deliveries and demand", "balance", (50, 10, 54), 6, False),
    ("Healthcare", "Report citation in the evidence set", "member", ("r3", "r1", "r2"), 0, True),
    ("Healthcare", "Gap between monitoring timestamps", "gap", (15, 10, 6), 5, False),
    ("AI reliability", "Claim linked to an available source ID", "member", ("s4", "s2", "s4"), 1, False),
    ("AI reliability", "Reported sum vs replayed sum", "sum", (21, 9, 13), 22, True),
    ("Water", "Groundwater forecast error in cm", "error", (210, 217, 9), 7, False),
    ("Water", "Paired laboratory reading disagreement", "error", (48, 36, 4), 12, True),
    ("Cybersecurity", "Post-quantum test transcript vs fixture ID", "match", ("v2", "v2"), 0, False),
    ("Cybersecurity", "Issuer event order", "next", (9, 7), 8, True),
    ("Financial stability", "Repeated transaction ID", "duplicate", ("t2", "t1", "t2"), 1, True),
    ("Financial stability", "Stress indicator forecast error", "error", (18, 20, 3), 2, False),
    ("Disasters", "Flood warning vs gauge event", "match", (1, 1), 0, False),
    ("Disasters", "Slope marker movement in mm", "error", (24, 10, 9), 14, True),
    ("Agriculture", "Soil sample ID in field register", "member", ("s3", "s1", "s2"), 0, True),
    ("Agriculture", "Irrigation use above scheduled litres", "above", (72, 80), 0, False),
    ("Logistics", "Shipment delay in minutes", "gap", (80, 50, 20), 30, True),
    ("Logistics", "Custody handoff sequence", "next", (12, 11), 12, False),
    ("Reproducibility", "Recomputed product vs reported product", "product", (42, 6, 7), 42, False),
    ("Reproducibility", "Calibration record in manifest", "member", ("c0", "c1", "c2"), 0, True),
    ("Quantum computing", "Shot counts vs total", "sum", (100, 44, 56), 100, False),
    ("Quantum computing", "Error count above reference", "above", (7, 3), 4, True),
    ("Pollution", "Air quality forecast error", "error", (75, 71, 6), 4, False),
    ("Pollution", "Emissions inventory vs component sum", "sum", (100, 70, 34), 104, True),
)


def compare(kind, values):
    if any(v is None for v in values):
        raise ValueError("missing evidence")
    x, y, *tail = values
    if kind == "match":
        return int(x != y), x != y
    if kind in ("member", "duplicate"):
        present = x in values[1:]
        return int(present), present if kind == "duplicate" else not present
    if kind in ("sum", "product", "next"):
        total = {"sum": lambda: sum(values[1:]), "product": lambda: math.prod(values[1:]),
                 "next": lambda: y+1}[kind]()
        return total, x != total
    if kind == "balance":
        remaining = x+y-tail[0]
        return remaining, remaining < 0
    if kind == "above":
        return max(0, x-y), x > y
    limit, = tail
    if kind == "gap" and x < y:
        raise ValueError("reversed timestamps")
    difference = {"error": abs(x-y), "spread": abs(x-y), "drop": x-y, "gap": x-y}[kind]
    return difference, difference > limit


def opposite(kind, inputs, flagged):
    x, y, *tail = inputs
    if kind in ("member", "duplicate"):
        alt = "absent" if x in inputs[1:] else y
    elif kind == "match":
        alt = y if flagged else ("other" if isinstance(y, str) else 1-y)
    elif kind == "balance":
        alt = tail[0]-y+(1 if flagged else -1)
    elif kind == "above":
        alt = y if flagged else y+1
    elif kind in ("sum", "product", "next"):
        alt = compare(kind, inputs)[0]+int(not flagged)
    else:
        alt = y if flagged else y+tail[0]+1
    return (alt, *inputs[1:])


def need(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def replay(events, core=None):
    """Check IEL-1 public transition equations against a fixed final commitment."""
    head = "0"*64
    entropy = 0
    if core:
        state = core.State(42, 0, 0)
    for number, payload in enumerate(events, 1):
        units = 123+int(payload["review"])
        entropy += 1+math.isqrt(units)
        state_hash = digest(encode(dict(I=42, E=entropy, theta=number)))
        event_hash = digest(encode(dict(payload=payload, effect_units=units)))
        new_head = digest("|".join(map(str, (number, head, state_hash, event_hash, number))))
        if core:
            tau = core.Transition(payload, units)
            after = core.apply(state, tau)
            need(core.admissible(state, after), "inadmissible transition")
            entry = core.commit_entry(number, head, after, tau)
            need(entry.commit_hash == new_head, "IEL mismatch")
            state = after
        head = new_head
    return entropy, head


def main():
    core = None
    if CHECK_CORE:
        path = Path(__file__).with_name("iel1_core.py")
        need(hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
             == CORE_SHA256, "review changed IEL core")
        import importlib.util
        import sys
        spec = importlib.util.spec_from_file_location("application_iel", path)
        core = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = core
        spec.loader.exec_module(core)
    need(len(CASES) == 30 and len({r[0] for r in CASES}) == 15, "incomplete inventory")
    events = []
    for domain, name, kind, values, score, flag in CASES:
        need(compare(kind, values) == (score, flag), name)
        changed = opposite(kind, values, flag)
        need(compare(kind, changed)[1] is not flag, "unchanged decision: "+name)
        try:
            compare(kind, (None, *values[1:]))
        except ValueError:
            pass
        else:
            raise RuntimeError("missing evidence accepted")
        for inputs in (values, changed, values):
            result, review = compare(kind, inputs)
            events.append(dict(domain=domain, question=name, readings=inputs,
                               result=result, review=review))
        print(f"{domain} | {name} | {score} | review={flag}")
    entropy, head = replay(events, core)
    need(head == EXPECTED, "unexpected replay digest "+head)
    erased = [events[i-i%3] for i in range(len(events))]
    erased_entropy, erased_head = replay(erased, core)
    need(erased_entropy == entropy and erased_head != head, "history lost")
    need(replay(events[:-1], core)[1] != head, "truncation missed")
    need(replay(events[::-1], core)[1] != head, "reorder missed")
    need(compare("error", (75, 71, 6)) == compare("error", (85, 81, 6)), "offset control")
    print("PASS | 15 challenges | 30 examples | 30 reversals | 30 missing inputs rejected")
    print("90 transitions |", "IEL core + equation replay" if core else "portable equation replay", head)
    print("Same final counters, different histories. Shared offset invisible to difference test.")
    print("Synthetic examples only. No field accuracy or operational readiness established.")


if __name__ == "__main__":
    main()
