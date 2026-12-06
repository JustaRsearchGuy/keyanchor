#!/usr/bin/env bash
# Body of the keyanchor GitHub Action: verify, write the job summary, map the verdict to a check result.
set -uo pipefail
KA="python3 $GITHUB_ACTION_PATH/bin/keyanchor"
args=(--dir "$KA_DIR" verify)
while IFS=$' \t\r' read -r url; do [ -n "$url" ] && args+=(--explorer "$url"); done <<< "$KA_EXPLORER"  # trims blanks, CR
while IFS= read -r ref; do [ -n "$ref" ] && args+=(--ref "$ref"); done <<< "$KA_REFS"
while IFS= read -r file; do [ -n "$file" ] && args+=(--file "$file"); done <<< "$KA_FILES"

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
  *) status=unverifiable; echo "::error title=keyanchor::could not verify (exit $code)" ;;
esac
echo "status=$status" >> "$GITHUB_OUTPUT"
exit "$code"
