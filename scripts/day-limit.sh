#!/usr/bin/env bash
# The card function's daily limit (perDayCents in the config item), in whole dollars. Run in AWS CloudShell in the
# dedicated account, in the wyfn-aws folder. Set the same figure as the site's daily limit (Automation tab, Settings):
# a payment needs room under both.
#
#   bash scripts/day-limit.sh 2500      ($2,500 a day; 0 to 5000, the pilot's ceiling in code)
#   bash scripts/day-limit.sh           (shows the current limit)
#
# Upload the card function built Dec 6, 2026 or later FIRST: older code caps the pilot at $1,000, and with a higher
# figure stored it refuses every payment ("release config invalid") until the new code is in.
# Only that one setting changes. The write goes through only if nobody changed the settings since they were read.
set -euo pipefail
OLD_CODE='dZ2ZQhXFvZPRea7zraw/gckmVPLhKbDCblUPz3M79Ks=' # the Dec 5 card function: $1,000 a day at most
cur=$(aws dynamodb get-item --table-name wyfn-release --key '{"pk":{"S":"config"}}' --consistent-read --query 'Item.body.S' --output text)
[[ -n "$cur" && "$cur" != None ]] || { echo "No settings item in the wyfn-release table."; exit 1; }
now=$(printf '%s' "$cur" | jq -r '.perDayCents // empty')
[[ "$now" =~ ^[0-9]+$ ]] || { echo "The stored settings have no perDayCents; fix them by hand (BK-SETUP 11)."; exit 1; }
if [[ $# -eq 0 ]]; then echo "Daily limit now: \$$((10#$now / 100))"; exit 0; fi
dollars="$1"
[[ "$dollars" =~ ^[0-9]{1,4}$ ]] && (( 10#$dollars <= 5000 )) || { echo "Whole dollars, 0 to 5000"; exit 2; }
dollars=$((10#$dollars))
if (( dollars > 1000 )); then
  code=$(aws lambda get-function --function-name wyfn-release --query 'Configuration.CodeSha256' --output text 2>/dev/null || true)
  [[ "$code" != "$OLD_CODE" ]] || { echo "The card function is still the Dec 5 code (\$1,000 a day at most). Put the new code on first: bash scripts/update-card-function.sh (BK-SETUP 13)."; exit 1; }
fi
new=$(printf '%s' "$cur" | jq -c --argjson c $((dollars * 100)) '.perDayCents = $c')
vals=$(jq -n --arg b "$new" --arg old "$cur" '{":b":{"S":$b},":old":{"S":$old}}')
if ! aws dynamodb update-item --table-name wyfn-release --key '{"pk":{"S":"config"}}' \
  --update-expression 'SET body = :b' --condition-expression 'body = :old' --expression-attribute-values "$vals"; then
  echo "Not changed: the settings changed while this ran, or could not be matched exactly. Run it again."
  exit 1
fi
echo "Daily limit: \$$((10#$now / 100)) -> \$$dollars. Set the same on the Automation tab's Settings."
