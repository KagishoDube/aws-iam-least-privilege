#!/usr/bin/env bash
# Validate every policy in ../policies with IAM Access Analyzer.
set -euo pipefail
DIR="$(cd "$(dirname "$0")/../policies" && pwd)"

for f in "$DIR"/*.json; do
  echo "=== $(basename "$f") ==="
  aws accessanalyzer validate-policy \
    --policy-type IDENTITY_POLICY \
    --policy-document "file://$f" \
    --query 'findings[].{Type:findingType,Issue:issueCode,Detail:findingDetails}' \
    --output table
done
