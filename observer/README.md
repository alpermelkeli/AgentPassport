# Trust observer (S5): early prototype

The offline core of the observer: event format, sliding-window features, rule penalties, an isolation forest per agent image, the trust score and the resulting action (normal, step-up, suspend). It works on a list of events. There is no message queue, service or AX connection yet; those belong to W22-W30.

```sh
cd observer
python3 -m pip install -r requirements.txt
python3 -m pytest
python3 -m kya_observer.evaluate --split test
```

## Results on synthetic data

**All data is simulated.** `simulate.py` contains our assumptions about how agents behave; nothing was recorded from AX. The numbers show that the pipeline works and where it is weak. They must not be reported as RQ3 results.

Trained on 201 simulated benign runs (67 per agent type), measured on 300 other benign runs and 60 runs per attack. Parameters were chosen on the `dev` seeds; the `test` seeds were run once afterwards. Full output: [`results-synthetic.json`](results-synthetic.json).

| | Rules | Model | Rules + model |
|---|---|---|---|
| False suspensions per 100 benign runs | 1.7 | 0.0 | 2.7 |
| Injection (Example 2) detected | 98.3 % | 0 % | 98.3 % |
| Retry loop (Example 3) detected | 98.3 % | 98.3 % | 98.3 % |
| Flood of varied requests detected | 98.3 % | 0 % | 98.3 % |
| Slow out-of-scope probing detected | 93.3 % | 0 % | 93.3 % |
| Budget drained by small payments detected | 0 % | 0 % | 0 % |

- The project target is at most 2 false suspensions per 100 runs. The combination misses it here (2.7).
- The model adds speed on loops (median 12.7 s instead of 23.3 s) but no additional attack type in this simulation.
- Small payments inside the visa are not detected. This is residual risk RR1; the total limit is what bounds it.
- The flood rule was added after the first `dev` run showed that rules and model both missed floods, so its result is not independent evidence.

## Differences from design document v0.3

These need the team's agreement before section 5 is changed:

1. **Recovery uses elapsed time.** With recovery per event, an agent regains trust faster by sending more requests.
2. **"Budget > 80 %" and "new action" are charged once.** Charged per event, a normal task would be suspended after a few requests near the end of its budget.
3. **A rate rule was added** for floods.
4. **The anomaly score is calibrated** on benign runs, because raw isolation-forest scores do not span [0, 1].
5. The document shows a normal score of about 0.82, but the formula starts at 0.8 and only recovers towards 0.8, so it can never exceed 0.8.

## Needed from other components

[`schema/event.schema.json`](schema/event.schema.json) is a proposal for the signing-proxy and verifier owners. The important points:

- one `request_id` per HTTP request (the RFC 9421 nonce would work);
- exactly one component reports the outcome of a request: the verifier where there is one, the signing proxy otherwise;
- denials carry a machine-readable `reason`; bodies are never sent, only their digest;
- `budget_total` and `budget_spent` on every request that has a visa budget.
