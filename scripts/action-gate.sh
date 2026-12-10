#!/usr/bin/env bash
# Runs `pqgh gate` for the composite action in action.yml. Kept as a script so the tests can run it.
#
# Inputs (environment): PQGH_BUNDLE, PQGH_POLICY (ids separated by spaces), PQGH_SARIF_OUTPUT,
# PQGH_UPLOAD_SARIF, PQGH_CONFIG_ROOT, PQGH_LOCATION_URI. Outputs go to $GITHUB_OUTPUT:
# exit-code (0 pass, 1 policy mismatch, 2 evidence missing or invalid) and sarif-written (true/false).
# This script always exits 0 after it has written the outputs, so the action can upload the SARIF before it
# fails the job; the action's last step turns exit-code into the job result.
set -u

out="${GITHUB_OUTPUT:-/dev/null}"
bundle="${PQGH_BUNDLE:?bundle is required}"
policies=()
read -r -a ids <<<"${PQGH_POLICY:?policy is required}"
for id in "${ids[@]}"; do policies+=(--policy "$id"); done

fail_early() {
  echo "::error::$1"
  echo "exit-code=2" >>"$out"
  echo "sarif-written=false" >>"$out"
  exit 0
}

if [ "${PQGH_UPLOAD_SARIF:-false}" = "true" ] && [ -z "${PQGH_SARIF_OUTPUT:-}" ]; then
  fail_early "upload-sarif is true but sarif-output is empty: there is no file to upload"
fi

pqgh gate "$bundle" "${policies[@]}"
code=$?
written=false

if [ -n "${PQGH_SARIF_OUTPUT:-}" ]; then
  extra=()
  [ -n "${PQGH_CONFIG_ROOT:-}" ] && extra+=(--config-root "$PQGH_CONFIG_ROOT")
  [ -n "${PQGH_LOCATION_URI:-}" ] && extra+=(--location-uri "$PQGH_LOCATION_URI")
  rm -f "$PQGH_SARIF_OUTPUT"
  pqgh gate "$bundle" "${policies[@]}" --format sarif --output "$PQGH_SARIF_OUTPUT" ${extra[@]+"${extra[@]}"} >/dev/null
  sarif_code=$?
  if [ -f "$PQGH_SARIF_OUTPUT" ]; then
    written=true
  else
    echo "::error::no SARIF was written (see the message above); GitHub would not display results without a repository location"
    code=2
  fi
  if [ "$sarif_code" -ne "$code" ] && [ "$written" = true ]; then
    echo "::warning::the SARIF run exited $sarif_code but the text run exited $code"
  fi
fi

echo "exit-code=$code" >>"$out"
echo "sarif-written=$written" >>"$out"
exit 0
