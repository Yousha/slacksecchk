#!/usr/bin/env bash

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BINARY="$REPO_ROOT/artifacts/slacksecchk"
TEST_DIR="$(mktemp -d)"
OUTPUT="$TEST_DIR/output.txt"
trap 'rm -rf "$TEST_DIR"' EXIT
cd "$TEST_DIR"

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
   ! grep -Eq '}$' "$OUTPUT" ||
   ! grep -Fq '"schema_version":2' "$OUTPUT" ||
   ! grep -Fq '"tool":"slacksecchk"' "$OUTPUT" ||
   ! grep -Fq '"summary":' "$OUTPUT" ||
   ! grep -Fq '"passed":' "$OUTPUT" ||
   ! grep -Fq '"failed":' "$OUTPUT" ||
   ! grep -Fq '"unverified":' "$OUTPUT" ||
   ! grep -Fq '"findings":[' "$OUTPUT" ||
   ! grep -Fq '"rule_id":' "$OUTPUT" ||
   ! grep -Fq '"evidence":' "$OUTPUT" ||
   ! grep -Fq '"rule_id":"SSC-USER-HOME-SECURITY"' "$OUTPUT" ||
   ! grep -Fq '"rule_id":"SSC-CRON-AT-PERMISSIONS"' "$OUTPUT" ||
   ! grep -Fq '"rule_id":"SSC-ACCOUNT-AGING-SHELL-POLICY"' "$OUTPUT" ||
   ! grep -Fq '"rule_id":"SSC-SENSITIVE-LOG-PERMISSIONS"' "$OUTPUT" ||
   ! grep -Fq '"rule_id":"SSC-FIREWALL-SERVICE-EXPOSURE"' "$OUTPUT" ||
   grep -Fq '"rule_id":"SSC-COMPILER-TOOLCHAINS"' "$OUTPUT" ||
   grep -Fq '"rule_id":"SSC-TCP-WRAPPERS"' "$OUTPUT" ||
   grep -Fq '"rule_id":"SSC-LILO-PASSWORD"' "$OUTPUT" ||
   grep -Fq '"rule_id":"SSC-USB-STORAGE"' "$OUTPUT" ||
   grep -Fq '"rule_id":"SSC-SERVICE-FIREWALLD"' "$OUTPUT" ||
   grep -Fq '"rule_id":"SSC-AUDITD"' "$OUTPUT" ||
   grep -Fq '"rule_id":"SSC-LOGGING"' "$OUTPUT" ||
   grep -Fq '"rule_id":"SSC-HIGH-RISK-RC-SERVICES"' "$OUTPUT" ||
   grep -Fq '"rule_id":"SSC-SUID-SGID-FILES"' "$OUTPUT" ||
   grep -Fq '"rule_id":"SSC-WORLD-WRITABLE-FILES"' "$OUTPUT" ||
   grep -Fq '"rule_id":"SSC-SSH-CONFIG"' "$OUTPUT" ||
   grep -Fq '"rule_id":"SSC-PASSWORD-REUSE-POLICY"' "$OUTPUT" ||
   grep -Fq '"inventory":' "$OUTPUT"; then
    echo "FAIL - JSON output is not a single valid-shaped summary document"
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
   ! grep -Eq '}$' "$OUTPUT" ||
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


# Removed rule-management and INI options must no longer be accepted.
for removed_option in \
    "--enable-rule=SSC-SSH-EFFECTIVE-CONFIG" \
    "--disable-rule=SSC-SSH-EFFECTIVE-CONFIG" \
    "--config=/dev/null" \
    "--min-severity=HIGH"; do
    if "$BINARY" "$removed_option" >"$OUTPUT" 2>&1; then
        echo "FAIL - removed option was accepted: $removed_option"
        exit 1
    else
        status=$?
        if [[ $status -ne 2 ]]; then
            echo "FAIL - removed option returned $status instead of 2: $removed_option"
            cat "$OUTPUT"
            exit 1
        fi
    fi
done
echo "PASS - rule-management and INI options are rejected"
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

# Verify the Classic Unix CLI header and summary are present in text output.
for required_text in \
    "Slackware Security Configuration Checker" \
    "System Information" \
    "Hostname:" \
    "Distribution:" \
    "Kernel:" \
    "Architecture:" \
    "Scan started:" \
    "Audit Summary" \
    "Total checks:" \
    "Passed:" \
    "Warnings:" \
    "Failures:" \
    "Skipped:" \
    "Execution errors:" \
    "Audit duration:" \
    "Final status:" \
    "Report files:" \
    "JSON: ./slacksecchk-report.json"; do
    if ! grep -Fq "$required_text" "$OUTPUT"; then
        echo "FAIL - expected text UI element missing: $required_text"
        cat "$OUTPUT"
        exit 1
    fi
done
echo "PASS - text output includes system information and audit summary"

if [[ ! -f "./slacksecchk-report.json" ]] ||
   [[ "$(stat -c '%a' "./slacksecchk-report.json")" != "600" ]] ||
   ! grep -Fq '"schema_version":2' "./slacksecchk-report.json" ||
   ! grep -Fq '"findings":[' "./slacksecchk-report.json"; then
    echo "FAIL - text-mode JSON report was not safely generated"
    ls -l "./slacksecchk-report.json" 2>/dev/null || true
    exit 1
fi
echo "PASS - text-mode JSON report is valid and owner-only"

# A pre-existing symlink at the report path must never be followed.
printf '%s\n' 'preserve-this-file' > "./report-target.txt"
rm -f "./slacksecchk-report.json"
ln -s "./report-target.txt" "./slacksecchk-report.json"
symlink_status=0
SLACKSECCHK_TEST_MODE=1 "$BINARY" >"$OUTPUT" 2>&1 || symlink_status=$?
if [[ $symlink_status -ne 0 ]] ||
   ! grep -Fq 'JSON: Unavailable' "$OUTPUT" ||
   ! grep -Fxq 'preserve-this-file' "./report-target.txt"; then
    echo "FAIL - report writer followed or damaged a symlink"
    cat "$OUTPUT"
    exit 1
fi
rm -f "./slacksecchk-report.json" "./report-target.txt"
echo "PASS - JSON report writer rejects symlink destinations"

# A hard-linked report destination must not truncate another file.
printf '%s\n' 'preserve-hardlink-target' > "./hardlink-target.txt"
ln "./hardlink-target.txt" "./slacksecchk-report.json"
hardlink_status=0
SLACKSECCHK_TEST_MODE=1 "$BINARY" >"$OUTPUT" 2>&1 || hardlink_status=$?
if [[ $hardlink_status -ne 0 ]] ||
   ! grep -Fq 'JSON: Unavailable' "$OUTPUT" ||
   ! grep -Fxq 'preserve-hardlink-target' "./hardlink-target.txt"; then
    echo "FAIL - report writer damaged a hard-linked file"
    cat "$OUTPUT"
    exit 1
fi
rm -f "./slacksecchk-report.json" "./hardlink-target.txt"
echo "PASS - JSON report writer rejects hard-linked destinations"

for removed_check in \
    '[Slackware] Checking for compilers...' \
    '[Slackware] Checking tcp_wrappers...' \
    '[Slackware] Checking LILO password...' \
    '[CIS] Checking USB storage devices...' \
    "[CIS] Checking if service 'firewalld' is running..." \
    '[CIS] Checking audit logging...' \
    '[CIS] Checking logging configurations...' \
    '[Slackware] Checking high-risk rc.d scripts...' \
    '[CIS] Checking for SUID/SGID files...' \
    '[CIS] Checking for world-writable files...' \
    '[CIS] Checking SSH configuration...' \
    '[CIS] Checking password reuse policy...' \
    'usb_storage'; do
    if grep -Fq "$removed_check" "$OUTPUT"; then
        echo "FAIL - removed check is still displayed: $removed_check"
        exit 1
    fi
done
echo "PASS - all selected audit checks are absent"

if grep -Fq "Audit has finished" "$OUTPUT"; then
    echo "PASS - audit completes"
else
    echo "FAIL - audit completion message not found"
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
