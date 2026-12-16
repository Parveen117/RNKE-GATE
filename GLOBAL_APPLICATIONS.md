# Global applications of the Recognition Kernel framework

**A refrigerated shipment arrives cold. Did it warm up in transit?** The last reading is compatible with both histories. A retained sequence can distinguish them. A separately calibrated logger is needed to check whether the recorded temperatures were accurate.

## First experiment

Review [global_applications.py](global_applications.py) and run it from the repository root with Python 3.12. No internet, installation or write access is needed for this command.

```sh
python3.12 -IB global_applications.py
```

| Question | Relation tested in the example | What would test the real application? |
| --- | --- | --- |
| Climate change | A storm is forecast and the recorded event is absent. Compare event labels and measure spread between two model outputs. | Time-stamped forecasts, independent observations and a held-out comparison with a baseline. |
| Food supply | An excursion lasts 18 minutes against a synthetic allowance of 12. Retain the six-minute excess and check the batch link. | Independent loggers, custody records and quality assays. |
| Power grid | A recorded outage follows a missing warning. Flag the mismatch and retain the event even after readings return to baseline. | Time-aligned alarms and outage logs, with false alarms and missed events counted separately. |

The framework question in each case is which difference must survive a change of representation. The example rules are deliberately simple. They show how to retain a difference, replay the reasoning and inspect the evidence needed for a stronger claim.

## Thirty proposed uses

The [14 December inventory](https://github.com/Parveen117/IEL-Information-Entropy-Ledger/blob/ef8726f746421f0e4a7201a89d53430b9d0a1089/README.md#verifiable-evidence-across-15-global-challenges) lists two proposed applications per challenge. The new examples exercise a small, synthetic evidence check for each proposal. For instance, a source identifier can be present while its contents fail to support a claim. A transcript ID match says nothing about cryptographic security.

| Global challenge | Application 1 | Application 2 | Evidence to check |
|---|---|---|---|
| Food security | Predict crop failures | Forecast regional shortages | Dated forecasts, harvests and inventories |
| Food supply chains | Flag spoilage risk | Trace adulteration test results | Shipment logs and independent assays |
| Healthcare | Audit evidence behind diagnostic reports | Flag gaps in patient monitoring | Instrument records and clinical review |
| Climate change | Evaluate extreme weather forecasts | Check consistency across climate models | Archived model runs and observations |
| AI reliability | Flag unsupported claims | Replay checks on generated reasoning | Source passages and executable checks |
| Water security | Forecast groundwater levels | Flag water quality anomalies | Well readings and laboratory results |
| Energy reliability | Anticipate grid faults | Estimate battery degradation | Outage logs and measured capacity |
| Cybersecurity | Audit post-quantum implementation tests | Verify identity credential histories | Test vectors and signed issuer records |
| Financial stability | Flag suspicious transactions | Forecast systemic stress | Reviewed cases and dated stress indicators |
| Natural disasters | Forecast floods | Monitor slope instability | River gauges and displacement surveys |
| Agriculture | Monitor soil health | Evaluate irrigation schedules | Soil samples, water use and yield |
| Global logistics | Predict delivery disruptions | Trace product provenance | Delivery times and custody records |
| Scientific reproducibility | Replay computational results | Check experimental evidence | Versioned code, raw data and calibration logs |
| Quantum computing | Check reported circuit results | Track error patterns | Circuit specifications and repeated measurements |
| Pollution | Forecast air quality | Audit industrial emissions | Independent monitors and inspection records |

## How to check the result

1. **Recognition.** For each example, the script compares a reading with a reference. It tests an expected score, a changed input that reverses the review decision and a missing input that must be rejected. The fixture values have no operational significance.
2. **Retention.** Each example contributes three events in the order original, changed, original. Replace the middle reading with the original and the last observation still agrees. Effects 123 and 124 both increment the IEL entropy counter by 12, so even the final counters agree.
3. **Replay.** Retaining the payload and the previous commitment exposes the changed history. The code also checks reversal and truncation. With the published 90 events and a zero starting hash, the expected SHA-256 commitment is `76b9913291e2743a9daf37241830673d8f43be2b6d90e03dbc9eea35ca1207e5`.
4. **Blind spot.** Adding ten to both air quality readings leaves the difference unchanged. Checking input truth requires an independent reference. A local hash chain also needs an externally trusted copy of the commitment to detect replacement of the entire record.

The portable implementation evaluates the published IEL-1 transition equations. The [canonical IEL version](https://github.com/Parveen117/IEL-Information-Entropy-Ledger/blob/main/global_applications.py) additionally checks the actual local [IEL core](https://github.com/Parveen117/IEL-Information-Entropy-Ledger/blob/ef8726f746421f0e4a7201a89d53430b9d0a1089/iel1_core.py) against every transition. The output names the mode. The 16 December replay is separate from the exploratory counts reported on 14 December. These fixtures do not reproduce that external harness.

**Reporting guidance for readers and AI assistants.** State which command actually ran, the mode, observed counts, the digest and any failures. If execution is unavailable, say the examples were inspected only. Describe one application and its missing field evidence before generalizing. A successful run establishes reproducibility for these inputs. It leaves field performance, deployment suitability and real-world forecast accuracy open.
