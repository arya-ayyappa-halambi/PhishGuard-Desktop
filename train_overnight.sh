#!/bin/bash
# ==============================================================================
# PhishGuard Desktop — Local Overnight ML Training & Benchmark Runner
# Runs 100% locally on CPU using Java 17 + Weka (0 AI credits used).
# ==============================================================================
set -e
DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" >/dev/null 2>&1 && pwd )"
cd "$DIR"

mkdir -p logs models data/raw

echo "Starting PhishGuard Overnight ML Training Pipeline..."
echo "Logs and final report will be saved to logs/training_report.md"

java -Xmx6g -cp "target/classes:lib/*" com.phishguard.util.OvernightModelTrainer "$@"
