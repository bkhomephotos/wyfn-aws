#!/usr/bin/env bash
# Puts a reviewed build of the card function (releases/*.zip in this repo) on the wyfn-release Lambda, from AWS
# CloudShell, so it can be done from a phone. Then, optionally, sets the daily limit (scripts/day-limit.sh).
#
#   bash scripts/update-card-function.sh releases/card-function-2026-12-06.zip <SHA256 from the chat> [dollars]
#
# The SHA256 comes from the chat with Claude, not from this repo: a zip that doesn't match it is refused, so a changed
# file here can't reach the Lambda. The same hash is what the Lambda console shows under "Code properties".
set -euo pipefail
zip="${1:?usage: update-card-function.sh ZIP SHA256 [dollars]}"
want="${2:?usage: update-card-function.sh ZIP SHA256 [dollars]}"
[[ -f "$zip" ]] || { echo "No file $zip here (run git pull in the wyfn-aws folder)."; exit 1; }
got=$(openssl dgst -sha256 -binary "$zip" | base64)
[[ "$got" == "$want" ]] || { echo "Refused: $zip has SHA256 $got, not the $want from the chat."; exit 1; }
cur=$(aws lambda get-function --function-name wyfn-release --query 'Configuration.CodeSha256' --output text)
if [[ "$cur" == "$want" ]]; then
  echo "Card function already has this code ($want)."
else
  echo "Card function now: $cur (to go back, upload the zip with that SHA256)."
  aws lambda update-function-code --function-name wyfn-release --zip-file "fileb://$zip" --query 'CodeSha256' --output text >/dev/null
  aws lambda wait function-updated --function-name wyfn-release || { echo "AWS is still applying the update; run the same line again in a minute."; exit 1; }
  cur=$(aws lambda get-function --function-name wyfn-release --query 'Configuration.CodeSha256' --output text)
  [[ "$cur" == "$want" ]] || { echo "The Lambda reports $cur after the upload, not $want. Stop and tell Claude."; exit 1; }
  echo "Card function updated: $want"
fi
if [[ $# -ge 3 ]]; then bash "$(dirname "$0")/day-limit.sh" "$3"; fi
