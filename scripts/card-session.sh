#!/usr/bin/env bash
# A card's security code, when the card was stored with --no-cvv. Encrypted here with the card key (BK may encrypt,
# only the release function may decrypt) and kept with an expiry; after it, payments on that card stop until BK runs
# this again. Run in AWS CloudShell in the dedicated account.
#
#   bash scripts/card-session.sh debit 8        (hours, at most 12; the attended pilot's first design)
#   bash scripts/card-session.sh debit keep     (no expiry: kept until replaced or removed; BK, Dec 4, 2026)
#   bash scripts/card-session.sh debit stop     (removes the code now: payments on that card stop)
#
# "keep" spares a daily step and retyping the card. Every payment still needs a grant from the site within the caps
# and, in attended mode, BK's passkey approval checked here in AWS; the code is only as exposed as the card number,
# which is stored the same way. A later "debit 8" replaces a kept code with one that expires.
set -euo pipefail
slot="${1:?usage: card-session.sh debit|chase HOURS|keep|stop}"; hours="${2:-8}"
[[ "$slot" == debit || "$slot" == chase ]] || { echo "slot must be debit or chase"; exit 2; }
if [[ "$hours" == stop ]]; then
  aws dynamodb delete-item --table-name wyfn-release --key "{\"pk\":{\"S\":\"cvv#$slot\"}}"
  echo "Security code removed for $slot: its payments stop until you set it again."
  exit 0
fi
if [[ "$hours" == keep ]]; then
  exp=4102444800 # 2100-01-01: no practical expiry
else
  [[ "$hours" =~ ^[0-9]+$ ]] && (( hours >= 1 && hours <= 12 )) || { echo "1 to 12 hours, keep or stop"; exit 2; }
  exp=$(( $(date +%s) + hours * 3600 ))
fi
key=$(aws kms list-aliases --query "Aliases[?AliasName=='alias/wyfn-card'].TargetKeyId" --output text)
read -rsp "Security code: " cvv; echo
[[ "$cvv" =~ ^[0-9]{3,4}$ ]] || { echo "3 or 4 digits"; exit 2; }
blob=$(printf '%s' "$cvv" | aws kms encrypt --key-id "$key" --plaintext fileb:///dev/stdin --encryption-context purpose=wyfn-cvv-session,slot="$slot" --query CiphertextBlob --output text)
unset cvv
aws dynamodb put-item --table-name wyfn-release --item "{\"pk\":{\"S\":\"cvv#$slot\"},\"blob\":{\"B\":\"$blob\"},\"expiresAt\":{\"N\":\"$exp\"}}"
if [[ "$hours" == keep ]]; then echo "Security code kept for $slot (no expiry). To remove it: bash card-session.sh $slot stop"
else echo "Security code set for $hours hours."; fi
