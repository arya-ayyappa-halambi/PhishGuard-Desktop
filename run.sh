#!/bin/bash
# ==============================================================================
# PhishGuard Desktop — Application Launcher Script
# ==============================================================================
set -e
DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" >/dev/null 2>&1 && pwd )"
cd "$DIR"

echo "Starting PhishGuard Desktop..."
java -cp "target/classes:lib/*" com.phishguard.ui.MainFrame "$@"
