#!/usr/bin/env bash

set -euo pipefail

BINARY="./artifacts/slacksecchk"
TEST_DIR="$(mktemp -d)"
OUTPUT="$TEST_DIR/output.txt"
trap 'rm -rf "$TEST_DIR"' EXIT

if [[ ! -x "$BINARY" ]]; then
    echo "Test setup error: $BINARY is missing or not executable. Run 'make' first." >&2
    exit 2
fi

echo "Running SlackSecChk smoke tests..."

if ! "$BINARY" --help >"$OUTPUT" 2>&1 || ! grep -Fq "Usage: slacksecchk" "$OUTPUT" || ! grep -Fq -- "--inventory" "$OUTPUT"; then
    echo "FAIL - help output"
    cat "$OUTPUT"
    exit 1
fi
echo "PASS - help output"

if ! "$BINARY" --version >"$OUTPUT" 2>&1 || ! grep -Fxq "slacksecchk 1.1.0.0" "$OUTPUT"; then
    echo "FAIL - version output"
    cat "$OUTPUT"
    exit 1
fi
echo "PASS - version output"

if "$BINARY" --invalid-option >"$OUTPUT" 2>&1; then
    echo "FAIL - invalid option was accepted"
    exit 1
else
    status=$?
    if [[ $status -ne 2 ]]; then
        echo "FAIL - invalid option returned $status instead of 2"
        cat "$OUTPUT"
        exit 1
    fi
fi
echo "PASS - invalid option returns exit code 2"

if ! NO_COLOR=1 SLACKSECCHK_TEST_MODE=1 "$BINARY" >"$OUTPUT" 2>&1; then
    echo "FAIL - NO_COLOR audit execution"
    cat "$OUTPUT"
    exit 1
fi
if awk 'index($0, sprintf("%c", 27)) { found=1; exit } END { exit !found }' "$OUTPUT"; then
    echo "FAIL - NO_COLOR did not suppress ANSI escapes"
    exit 1
fi
echo "PASS - NO_COLOR suppresses ANSI escapes"

if ! SLACKSECCHK_TEST_MODE=1 "$BINARY" --color=always >"$OUTPUT" 2>&1; then
    echo "FAIL - forced-color audit execution"
    cat "$OUTPUT"
    exit 1
fi
if ! awk 'index($0, sprintf("%c", 27)) { found=1; exit } END { exit !found }' "$OUTPUT"; then
    echo "FAIL - --color=always did not emit ANSI escapes"
    exit 1
fi
echo "PASS - --color=always emits ANSI escapes"

if ! SLACKSECCHK_TEST_MODE=1 "$BINARY" --no-color >"$OUTPUT" 2>&1; then
    echo "FAIL - no-color audit execution"
    cat "$OUTPUT"
    exit 1
fi
if awk 'index($0, sprintf("%c", 27)) { found=1; exit } END { exit !found }' "$OUTPUT"; then
    echo "FAIL - --no-color emitted ANSI escapes"
    exit 1
fi
echo "PASS - --no-color suppresses ANSI escapes"

if ! SLACKSECCHK_TEST_MODE=1 "$BINARY" >"$OUTPUT" 2>&1; then
    echo "FAIL - automatic-color audit execution"
    cat "$OUTPUT"
    exit 1
fi
if awk 'index($0, sprintf("%c", 27)) { found=1; exit } END { exit !found }' "$OUTPUT"; then
    echo "FAIL - automatic color emitted ANSI escapes to redirected output"
    exit 1
fi
echo "PASS - automatic color is disabled for redirected output"

json_status=0
SLACKSECCHK_TEST_MODE=1 "$BINARY" --format=json >"$OUTPUT" 2>&1 || json_status=$?
if [[ $json_status -gt 2 ]]; then
    echo "FAIL - JSON mode returned unexpected exit code $json_status"
    cat "$OUTPUT"
    exit 1
fi
if [[ $(wc -l < "$OUTPUT") -ne 1 ]] ||
   [[ $(head -c 1 "$OUTPUT") != "{" ]] ||
   ! grep -Eq '\\}$' "$OUTPUT" ||
   ! grep -Fq '"schema_version":2' "$OUTPUT" ||
   ! grep -Fq '"tool":"slacksecchk"' "$OUTPUT" ||
   ! grep -Fq '"summary":' "$OUTPUT" ||
   ! grep -Fq '"passed":' "$OUTPUT" ||
   ! grep -Fq '"failed":' "$OUTPUT" ||
   ! grep -Fq '"unverified":' "$OUTPUT" ||
   ! grep -Fq '"findings":[' "$OUTPUT" ||
   ! grep -Fq '"rule_id":' "$OUTPUT" ||
   ! grep -Fq '"evidence":' "$OUTPUT" ||
   grep -Fq '"inventory":' "$OUTPUT"; then
    echo "FAIL - JSON output is not a single valid-shaped summary document"
    printf '  diagnostics: lines=%s first=%q ends_with_brace=%s inventory_key=%s\\n' \\
        "$(wc -l < "$OUTPUT")" \\
        "$(head -c 1 "$OUTPUT")" \\
        "$(if grep -Eq '\\}$' "$OUTPUT"; then echo yes; else echo no; fi)" \\
        "$(if grep -Fq '"inventory":' "$OUTPUT"; then echo present; else echo absent; fi)"
    cat "$OUTPUT"
    exit 1
fi
echo "PASS - JSON output and audit exit status"

sarif_status=0
SLACKSECCHK_TEST_MODE=1 "$BINARY" --format=sarif >"$OUTPUT" 2>&1 || sarif_status=$?
if [[ $sarif_status -gt 2 ]]; then
    echo "FAIL - SARIF mode returned unexpected exit code $sarif_status"
    cat "$OUTPUT"
    exit 1
fi
if [[ $(wc -l < "$OUTPUT") -ne 1 ]] ||
   [[ $(head -c 1 "$OUTPUT") != "{" ]] ||
   [[ $(tail -n 1 "$OUTPUT" | tr -d '\n' | tail -c 1) != "}" ]] ||
   ! grep -Fq '"$schema":"https://json.schemastore.org/sarif-2.1.0.json"' "$OUTPUT" ||
   ! grep -Fq '"version":"2.1.0"' "$OUTPUT" ||
   ! grep -Fq '"tool":{"driver":' "$OUTPUT" ||
   ! grep -Fq '"rules":[' "$OUTPUT" ||
   ! grep -Fq '"results":[' "$OUTPUT"; then
    echo "FAIL - SARIF output is not a single SARIF 2.1.0 document"
    cat "$OUTPUT"
    exit 1
fi
echo "PASS - SARIF 2.1.0 output and audit exit status"
inventory_status=0
"$BINARY" --inventory >"$OUTPUT" 2>&1 || inventory_status=$?
if [[ $inventory_status -ne 0 ]] ||
   [[ $(wc -l < "$OUTPUT") -ne 1 ]] ||
   ! grep -Fq '"tool":"slacksecchk"' "$OUTPUT" ||
   ! grep -Fq '"schema_version":1' "$OUTPUT" ||
   ! grep -Fq '"inventory":{' "$OUTPUT" ||
   ! grep -Fq '"system":{' "$OUTPUT" ||
   ! grep -Fq '"cpu":{' "$OUTPUT" ||
   ! grep -Fq '"memory":{' "$OUTPUT" ||
   grep -Fq '"findings":[' "$OUTPUT" ||
   grep -Fq 'Auditing system security' "$OUTPUT"; then
    echo "FAIL - standalone inventory output"
    cat "$OUTPUT"
    exit 1
fi
echo "PASS - standalone inventory output"

# --inventory with --format=text must remain inventory-only.
text_inventory_status=0
"$BINARY" --inventory --format=text >"$OUTPUT" 2>&1 || text_inventory_status=$?
if [[ $text_inventory_status -ne 0 ]] ||
   ! grep -Fq '"inventory":{' "$OUTPUT" ||
   grep -Fq '"findings":[' "$OUTPUT"; then
    echo "FAIL - inventory with explicit text format"
    cat "$OUTPUT"
    exit 1
fi
echo "PASS - inventory with explicit text format"

combined_status=0
SLACKSECCHK_TEST_MODE=1 "$BINARY" --format=json --inventory >"$OUTPUT" 2>&1 || combined_status=$?
if [[ $combined_status -gt 2 ]] ||
   ! grep -Fq '"schema_version":2' "$OUTPUT" ||
   ! grep -Fq '"findings":[' "$OUTPUT" ||
   ! grep -Fq '"inventory":{"schema_version":1' "$OUTPUT"; then
    echo "FAIL - combined audit and inventory JSON output"
    cat "$OUTPUT"
    exit 1
fi
echo "PASS - combined audit and inventory JSON output"

# Verify option order does not change combined JSON behavior.
combined_reverse_status=0
SLACKSECCHK_TEST_MODE=1 "$BINARY" --inventory --format=json >"$OUTPUT" 2>&1 || combined_reverse_status=$?
if [[ $combined_reverse_status -gt 2 ]] ||
   ! grep -Fq '"findings":[' "$OUTPUT" ||
   ! grep -Fq '"inventory":{"schema_version":1' "$OUTPUT"; then
    echo "FAIL - combined JSON output with reversed option order"
    cat "$OUTPUT"
    exit 1
fi
echo "PASS - combined JSON output with reversed option order"

if "$BINARY" --format=sarif --inventory >"$OUTPUT" 2>&1; then
    echo "FAIL - incompatible SARIF inventory option was accepted"
    exit 1
else
    status=$?
    if [[ $status -ne 2 ]]; then
        echo "FAIL - incompatible SARIF inventory option returned $status"
        cat "$OUTPUT"
        exit 1
    fi
fi
echo "PASS - SARIF rejects inventory option"


# Rule-management CLI options and config-file behavior.
cat >"$TEST_DIR/slacksecchk.conf" <<'EOF'
disable_rule = SSC-FILE-PERMISSIONS-PASSWD
minimum_severity = HIGH
EOF
config_status=0
SLACKSECCHK_TEST_MODE=1 "$BINARY" --format=json --config="$TEST_DIR/slacksecchk.conf" >"$OUTPUT" 2>&1 || config_status=$?
if [[ $config_status -gt 2 ]] ||
   grep -Fq '"rule_id":"SSC-FILE-PERMISSIONS-PASSWD"' "$OUTPUT"; then
    echo "FAIL - rule configuration was not applied"
    cat "$OUTPUT"
    exit 1
fi
if grep -Fq '"severity":"LOW"' "$OUTPUT" || grep -Fq '"severity":"MEDIUM"' "$OUTPUT" || grep -Fq '"severity":"INFO"' "$OUTPUT"; then
    echo "FAIL - minimum severity filter was not applied"
    cat "$OUTPUT"
    exit 1
fi
echo "PASS - config file disables rules and filters minimum severity"

cli_status=0
SLACKSECCHK_TEST_MODE=1 "$BINARY" --format=json --disable-rule=SSC-FILE-PERMISSIONS-PASSWD >"$OUTPUT" 2>&1 || cli_status=$?
if [[ $cli_status -gt 2 ]] || grep -Fq '"rule_id":"SSC-FILE-PERMISSIONS-PASSWD"' "$OUTPUT"; then
    echo "FAIL - --disable-rule was not applied"
    cat "$OUTPUT"
    exit 1
fi
echo "PASS - CLI rule override"


if ! SLACKSECCHK_TEST_MODE=1 PATH="$TEST_DIR/bin:$PATH" "$BINARY" >"$OUTPUT" 2>&1; then
    echo "FAIL - audit returned a non-zero exit status"
    cat "$OUTPUT"
    exit 1
fi

if grep -Fq "Auditing system security" "$OUTPUT"; then
    echo "PASS - audit starts"
else
    echo "FAIL - audit start message not found"
    cat "$OUTPUT"
    exit 1
fi

if grep -Fq "Audit has finished" "$OUTPUT"; then
    echo "PASS - audit completes"
else
    echo "FAIL - audit completion message not found"
    cat "$OUTPUT"
    exit 1
fi

if grep -Fq "filesystem scan skipped in test mode" "$OUTPUT"; then
    echo "PASS - filesystem scans are isolated from the CI host"
else
    echo "FAIL - safe filesystem test mode was not applied"
    cat "$OUTPUT"
    exit 1
fi

# Phase 16: verify the SSH host-key audit is registered in structured output.
ssh_key_status=0
SLACKSECCHK_TEST_MODE=1 "$BINARY" --format=json >"$OUTPUT" 2>&1 || ssh_key_status=$?
if [[ $ssh_key_status -gt 2 ]] || ! grep -Fq '"rule_id":"SSC-SSH-HOST-KEY-PERMISSIONS"' "$OUTPUT"; then
    echo "FAIL - SSH host-key permission rule missing from JSON findings"
    cat "$OUTPUT"
    exit 1
fi
echo "PASS - SSH host-key permission rule is registered"


# Phase 17: remediation plans are manual-only and never apply changes.
plan_status=0
SLACKSECCHK_TEST_MODE=1 "$BINARY" --remediation-plan >"$OUTPUT" 2>&1 || plan_status=$?
if [[ $plan_status -gt 2 ]] ||
   ! grep -Fq '"mode":"manual-dry-run"' "$OUTPUT" ||
   ! grep -Fq '"changes_applied":false' "$OUTPUT" ||
   grep -Fq '"applied":true' "$OUTPUT"; then
    echo "FAIL - remediation plan safety contract"
    cat "$OUTPUT"
    exit 1
fi
echo "PASS - remediation plan is manual-only and makes no changes"

if "$BINARY" --remediation-plan --inventory >"$OUTPUT" 2>&1; then
    echo "FAIL - incompatible remediation-plan inventory options were accepted"
    exit 1
else
    status=$?
    if [[ $status -ne 2 ]]; then
        echo "FAIL - incompatible remediation-plan options returned $status"
        cat "$OUTPUT"
        exit 1
    fi
fi
echo "PASS - remediation plan rejects inventory combination"

echo "Smoke tests passed."
