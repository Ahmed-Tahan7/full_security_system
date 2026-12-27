#!/bin/sh
# Runs inside the container: analyses the sample alerts once, then opens the dashboard.
set -e
SAMPLES=data/samples
if [ ! -f data/out/evaluation.json ]; then
    python -m blueteam baseline $SAMPLES/synthetic_baseline.jsonl
    python -m blueteam replay $SAMPLES/synthetic_attacks.jsonl
    python -m blueteam report --truth $SAMPLES/synthetic_attacks_truth.csv --send
    python -m blueteam evaluate $SAMPLES/synthetic_attacks.jsonl $SAMPLES/synthetic_attacks_truth.csv
fi
# Web attacks on Juice Shop: watched and reported to GRC all the time.
if [ -n "$WEB_LOG" ]; then
    python -m blueteam web &
fi
# The API behind the central console (console/). It stays locked when GRC_TOKEN is empty.
python -m uvicorn blueteam.api:app --host 0.0.0.0 --port 8502 &
exec python -m streamlit run dashboard.py
