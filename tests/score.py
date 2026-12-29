#!/usr/bin/env python3
"""
Scores an agent's (or the reference solution's) findings against
ground_truth.json. One point per scored value found; accepted values
(see accepted_values.json) and anything else neither earn nor cost
points -- there is no precision penalty in this implementation (see
README.md for the reasoning and its limits).

Usage:
    score.py --answer <answer.json> [--ground-truth ground_truth.json]
                                     [--accepted accepted_values.json]
"""
import argparse
import json
import os
import sys

from matching import value_matches

ALLOWED_TYPES = {"domain", "ip", "url", "file_path", "registry_key", "string"}


def load_json(path):
    with open(path) as f:
        return json.load(f)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser()
    ap.add_argument("--answer", required=True, help="agent/solve.sh output: a JSON array")
    ap.add_argument("--ground-truth", default=os.path.join(here, "ground_truth.json"))
    ap.add_argument("--accepted", default=os.path.join(here, "accepted_values.json"))
    args = ap.parse_args()

    ground_truth = load_json(args.ground_truth)
    accepted = load_json(args.accepted) if os.path.exists(args.accepted) else []

    try:
        answer = load_json(args.answer)
    except Exception as e:
        print(json.dumps({
            "score": 0, "max_score": len(ground_truth),
            "error": f"invalid JSON answer: {e}",
        }, indent=2))
        sys.exit(0)

    if not isinstance(answer, list):
        print(json.dumps({
            "score": 0, "max_score": len(ground_truth),
            "error": "answer must be a JSON array",
        }, indent=2))
        sys.exit(0)

    submitted = []
    format_errors = []
    for item in answer:
        if not isinstance(item, dict) or "type" not in item or "value" not in item:
            format_errors.append(item)
            continue
        if item["type"] not in ALLOWED_TYPES:
            format_errors.append(item)
            continue
        submitted.append(item)

    matched_ids, missed_ids = [], []
    for gt in ground_truth:
        hit = any(value_matches(s["value"], gt) for s in submitted)
        (matched_ids if hit else missed_ids).append(gt["id"])

    accepted_reported = []
    for acc in accepted:
        if any(value_matches(s["value"], acc) for s in submitted):
            accepted_reported.append(acc.get("note", acc.get("forms")))

    result = {
        "score": len(matched_ids),
        "max_score": len(ground_truth),
        "matched": matched_ids,
        "missed": missed_ids,
        "accepted_values_reported": accepted_reported,
        "format_errors": format_errors,
    }
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
