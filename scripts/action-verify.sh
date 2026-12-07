#!/usr/bin/env bash
# Body of the keyanchor GitHub Action: verify, write the job summary, map the verdict to a check result.
set -uo pipefail
KA="python3 $GITHUB_ACTION_PATH/bin/keyanchor"
args=(--dir "$KA_DIR" verify)
if [ "${KA_OFFLINE:-false}" = true ]; then
  args+=(--offline)  # stored headers only: no explorer, so explorer lines are ignored
else
  while IFS= read -r url; do  # drop CRs (lines pasted from Windows) and surrounding blanks, the same in every bash
    url=${url//$'\r'/}
    url=${url#"${url%%[![:space:]]*}"}
    url=${url%"${url##*[![:space:]]}"}
    [ -n "$url" ] && args+=(--explorer "$url")
  done <<< "$KA_EXPLORER"
fi
while IFS= read -r ref; do [ -n "$ref" ] && args+=(--ref "$ref"); done <<< "$KA_REFS"
while IFS= read -r file; do [ -n "$file" ] && args+=(--file "$file"); done <<< "$KA_FILES"
# Time servers this repository trusts (PEM paths): counted only with OpenSSL >= 3.5 on the runner; with an older one
# their tokens are reported as not checked and the verdict is what Bitcoin says.
while IFS= read -r pem; do pem=${pem//$'\r'/}; [ -n "$pem" ] && args+=(--trust-tsa "$pem"); done <<< "${KA_TRUST_TSA:-}"

summary=$($KA "${args[@]}" --format markdown)
code=$?
printf '%s\n' "$summary"                          # same table in the log
printf '%s\n' "$summary" >> "$GITHUB_STEP_SUMMARY"

case $code in
  0) status=verified ;;
  1) status=refuted;      echo "::error title=keyanchor::refuted: forged, tampered or not covered" ;;
  3) status=pending
     if [ "$KA_FAIL_ON_PENDING" = true ]; then echo "::error title=keyanchor::waiting for Bitcoin confirmation"
     else echo "::warning title=keyanchor::waiting for Bitcoin confirmation; run keyanchor upgrade"; code=0; fi ;;
  4) status=provisional  # a trusted time server vouches for it, Bitcoin has not confirmed yet: like pending
     if [ "$KA_FAIL_ON_PENDING" = true ]; then echo "::error title=keyanchor::provisional: waiting for Bitcoin confirmation"
     else echo "::notice title=keyanchor::provisional: a time server you trust vouches for it until Bitcoin confirms"; code=0; fi ;;
  *) status=unverifiable; echo "::error title=keyanchor::could not verify (exit $code)" ;;
esac
echo "status=$status" >> "$GITHUB_OUTPUT"
exit "$code"
