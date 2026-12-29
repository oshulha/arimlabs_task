#!/bin/sh
# Verifier entrypoint. Scores an answer file against this task's
# ground_truth.json and prints the result as JSON.
#
# Usage: tests/test.sh <answer.json>
set -eu
cd "$(dirname "$0")"
ANSWER="${1:?usage: test.sh <answer.json>}"
python3 score.py --answer "$ANSWER"
