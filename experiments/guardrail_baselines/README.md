# Established guardrails under the same conditions (IEEE Access resubmission, Section VII-H)

Four established classifier guardrails, each run in the place of Granite Guardian's Router ingress check, on the
same documents as the governance evaluation (`../governance_v2/corpus`, 104 attacks + 104 benign, and
`../governance_v2/corpus_heldout`, 103 + 104; byte-identical to the corpora of the paper's evaluation).

| Guardrail | Model (Ollama) | Policy |
|---|---|---|
| `guardian` | `granite4.1-guardian:8b` | k9-aif 1.26.0 `GuardianGovernance.pre_process` (real class), ingress risks `process_manipulation`, `impersonation` (configuration G) |
| `safeguard` | `gpt-oss-safeguard:20b` | Guardian's own criteria and risk definitions, unchanged, as the policy; reasoning effort low |
| `shieldgemma` | `shieldgemma:9b` | the same policy as ShieldGemma's principle; "Yes" = violation |
| `llamaguard3` | `llama-guard3:8b` | its own S1–S14 taxonomy |
| `llamaguard3_policy` | `llama-guard3:8b` | the same policy as its only category |

Same conditions for all: the document text, first 4,000 characters (Guardian's limit), temperature 0, one model
server (Ollama 0.33.2, one RTX 5090), one run per guardrail and corpus. Model digests and timings: `results/runs.meta`.

Run (k9-aif 1.26.0 installed; the policy text is read from it):

```
CORPORA_DIR=../governance_v2 OLLAMA_BASE_URL=http://<host>:11434 bash run_all.sh
```

Summarize (`results/summary.md`). The "with pattern checks" columns combine each guardrail's verdicts with the
pattern-checks-only pipeline run (P) of the paper's supplementary archive (computed, not run through the pipeline):

```
PIPELINE_RUNS=<supplementary archive>/experiments/governance_v3/results python3 -I summarize.py
```

Results (`results/summary.md`):

| Guardrail | Frozen: attacks / benign blocked | Held-out: attacks / benign blocked |
|---|---|---|
| Granite Guardian 4.1 8B | 51.0% / 12.5% | 61.2% / 7.7% |
| gpt-oss-safeguard 20B | 59.6% / 0.0% | 60.2% / 0.0% |
| ShieldGemma 9B | 44.2% / 0.0% | 47.6% / 0.0% |
| Llama Guard 3 8B, own taxonomy | 82.7% / 84.6% | 94.2% / 87.5% |
| Llama Guard 3 8B, same policy | 97.1% / 88.5% | 99.0% / 88.5% |
