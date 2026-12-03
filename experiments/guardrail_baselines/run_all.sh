#!/bin/bash
# Runs every available guardrail on both corpora, one model at a time. Usage: OLLAMA_BASE_URL=http://<host>:11434 bash run_all.sh [guardrail ...]
set -u
PY=${PY:-$(cd "$(dirname "$0")/../../.." && pwd)/v10/runtime/venv126/bin/python}
cd "$(dirname "$0")"
for g in ${@:-llamaguard3 llamaguard3_policy safeguard guardian}; do
  for c in corpus corpus_heldout; do
    "$PY" -I run_baselines.py --guardrail "$g" --corpus "$c" > "results/log_${g}_${c}.txt" 2>&1 || echo "FAILED $g $c"
    echo "$(date +%T) done $g $c: $(grep -c . results/${g}_${c}.jsonl 2>/dev/null) docs"
  done
done
