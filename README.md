# SlackSecChk

SlackSecChk is a C-based security-audit utility for Slackware Linux. It checks a selected set of system files and configuration settings against security-hardening recommendations.

[![Build and Test](https://github.com/Yousha/slacksecchk/actions/workflows/action.yml/badge.svg?branch=main)](https://github.com/Yousha/slacksecchk/actions/workflows/action.yml) [![Dependabot Updates](https://github.com/Yousha/slacksecchk/actions/workflows/dependabot/dependabot-updates/badge.svg?branch=main)](https://github.com/Yousha/slacksecchk/actions/workflows/dependabot/dependabot-updates) [![CodeQL](https://github.com/Yousha/slacksecchk/actions/workflows/github-code-scanning/codeql/badge.svg?branch=main)](https://github.com/Yousha/slacksecchk/actions/workflows/github-code-scanning/codeql)

> **Scope:** This project is an audit helper, not a complete CIS benchmark or NSA/DISA STIG compliance scanner. Its checks are selective and may require review for the target Slackware release and local system policy. A passing result does not certify compliance.

## Features

- Checks permissions on selected system files and directories.
- Reviews selected password and account-policy settings.
- Checks selected services, packages, logging, SSH, firewall, and kernel settings.
- Uses Slackware package records and `/etc/rc.d` service scripts where applicable.
- Organizes Slackware-specific checks into focused C modules for packages, services, boot, kernel, accounts, filesystems, networking, logging, and miscellaneous controls.
- Parses selected security configuration directives and active PAM module fields exactly, ignoring comments and treating incomplete or overlong records as unverifiable.
- Reviews effective OpenSSH daemon settings, SSH host private-key ownership and permissions, and additional kernel attack-surface sysctls when exposed by the running kernel.
- Bounds external audit commands with a 30-second default timeout and terminates their process groups when they exceed it.
- Assigns stable rule IDs and records structured findings with status, severity, category, evidence, remediation, and reference fields.

## Requirements

- Slackware Linux (the security checks are intended for Slackware; CI validates x86_64 builds and tests on Slackware 14.2 and 15.0, plus x86 builds and tests on Ubuntu).
- GCC and GNU Make to build from source.
- Root privileges are recommended when running the audit so checks can read protected system files and inspect system state.

## Screenshots

![SlackSecChk screenshot](resources/images/screenshots/1.png)

## Build

Clone the repository:

```bash
git clone https://github.com/Yousha/slacksecchk.git
cd slacksecchk
```

Build the executable:

```bash
make
```

The executable is created at `artifacts/slacksecchk`.

Select an explicit target architecture when required:

```bash
make clean && make ARCH=x86
make clean && make ARCH=x64
```

`ARCH=native` is the default. The x86 target uses GCC's `-m32` option and requires a working 32-bit compiler and C library; the x64 target uses `-m64`. The selected architecture is applied consistently to the application and test binaries.

Useful Make targets:

| Command | Description |
| --- | --- |
| `make` | Build the optimized executable. |
| `make debug` | Clean and build with debug symbols. |
| `make clean` | Remove generated build files. |
| `make test` | Build and run fixture-based unit tests plus the isolated smoke test. |
| `make checksums` | Generate a fresh `Checksums.sha256` manifest for the working tree. |
| `sudo make install` | Install to `/usr/local/bin/slacksecchk` (requires root privileges). |
| `sudo make uninstall` | Remove the installed executable (requires root privileges). |

## Versioning and releases

`VERSION.txt` is the single source of truth for the application version. The format is `MAJOR.MINOR.PATCH.BUILD` (four numeric components), for example `1.1.0.0`. The Makefile validates this value and supplies it to the application at compile time. The `--version` output and structured report metadata use the same value.

The current development version is `1.1.0.0`; it remains unreleased until a matching Git tag and GitHub release are published. Release tags must exactly match `VERSION.txt`. Use an ISO 8601 date (`YYYY-MM-DD`) in the changelog heading and release title: `slacksecchk VERSION - YYYY-MM-DD`.

## Command-line options

| Option | Description |
| --- | --- |
| `-h`, `--help` | Display command-line help and exit. |
| `-V`, `--version` | Display the application version and exit. |
| `--color=auto` | Enable colors only when standard output is a suitable terminal. |
| `--color=always` | Force ANSI colors, including when output is redirected. |
| `--color=never`, `--no-color` | Disable ANSI colors. |
| `--format=text` | Human-readable output (default). |
| `--format=json` | Emit a JSON report with summary counters and structured findings. |
| `--format=sarif` | Emit a SARIF 2.1.0 report for code-scanning and CI integrations. |
| `--inventory` | Emit a standalone JSON system inventory without running audit rules. Combine with `--format=json` to include inventory in an audit report. |
| `--remediation-plan` | Emit a JSON dry-run plan containing reviewed recommendations for failed findings. It never changes system files or service state. |
| `--config=FILE` | Load rule settings from a configuration file. |
| `--enable-rule=ID`, `--disable-rule=ID` | Enable or disable an individual rule. |
| `--min-severity=LEVEL` | Include structured findings at or above INFO, LOW, MEDIUM, HIGH, or CRITICAL. |

Automatic color detection also respects `NO_COLOR` and `TERM=dumb`. Unknown options print usage information and return exit code `2`.

## Machine-readable output

Use \`--format=json\` to emit a single JSON summary document instead of terminal text:

\`\`\`bash
sudo slacksecchk --format=json
\`\`\`

The schema-v2 document includes `schema_version`, `tool`, `version`, overall `status`, summary counters (`passed`, `failed`, `unverified`), and a `findings` array. Each finding contains `rule_id`, `title`, `description`, `severity`, `category`, `status`, `evidence`, `remediation`, and `references`. Rule IDs are stable identifiers assigned by the audit entry point. Existing rule output is adapted into this model; ANSI terminal escapes are removed from machine-readable evidence. Curated remediation guidance and manual references are attached to selected high-impact rules; fields remain empty when rule-specific guidance has not been reviewed. Findings distinguish `PASS`, `FAIL`, `WARN`, `ERROR`, `INFO`, and `NOT_APPLICABLE`; unavailable or incomplete checks remain unverified rather than being reported as confirmed failures. Status values are `PASS`, `FAIL`, `WARN`, `INFO`, `NOT_APPLICABLE`, and `ERROR`. In JSON mode, exit codes are `0` when no failed or unverified findings exist, `1` when at least one finding failed, and `2` when findings are unverified but none failed. Invalid command-line options also return `2` and write the error to stderr.

SARIF mode emits a SARIF 2.1.0 document with a deduplicated tool rule catalog and reportable findings. `FAIL`, `WARN`, `ERROR`, and `INFO` statuses are emitted as SARIF results; `PASS` and `NOT_APPLICABLE` are retained in the JSON report but omitted from SARIF results. Severity maps to SARIF levels (`HIGH`/`CRITICAL` → `error`, `MEDIUM`/`LOW` → `warning`, `INFO` → `note`). The SARIF run properties include the same audit summary counters. Both machine-readable formats use the same structured finding store and automation exit-code policy.

### Rule management

All rules are enabled by default. Use `--disable-rule=ID` or `--enable-rule=ID` to override an individual rule. Use `--min-severity=LEVEL` to exclude structured findings below the selected severity from JSON/SARIF reports and summary counters; checks still execute, and human-readable text remains unchanged, so this option is a reporting filter, not a performance control. CLI rule overrides and the CLI severity threshold take precedence over values loaded from `--config=FILE`.

Configuration files accept one setting per line, with blank lines and comments supported:

```ini
# Disable checks that are not relevant to this host.
disable_rule = SSC-FILE-PERMISSIONS-PASSWD
enable_rule = SSC-SSH-CONFIG
minimum_severity = MEDIUM
```

Supported keys are `enable_rule`, `disable_rule`, and `minimum_severity`. Rule IDs are case-sensitive. Unknown keys, malformed lines, invalid IDs, unsupported severity values, unreadable files, and overlong lines cause the audit to stop with exit code `2`. See `slacksecchk.conf.example` for a complete starter file.

## Remediation plans

Generate a manual remediation plan from failed findings that have curated, rule-specific guidance:

```bash
sudo slacksecchk --remediation-plan
```

The JSON output contains finding evidence, the recommended action, references, and an explicit `manual-review-required` execution status. The plan is informational: `changes_applied` and every item's `applied` field are always `false`. No commands are executed to remediate findings, and no system files, permissions, services, or settings are modified. Findings without reviewed remediation guidance are omitted rather than given generic instructions. Warning and unverified findings are not presented as confirmed fixes. The option cannot be combined with `--inventory`.

## System inventory

Collect a standalone system snapshot without running security checks:

```bash
sudo slacksecchk --inventory
```

Combine inventory with the normal structured audit report:

```bash
sudo slacksecchk --format=json --inventory
```

The inventory JSON includes the OS release, kernel, architecture, hostname, uptime, CPU model and logical processor count, memory totals, Slackware package records, executable `/etc/rc.d` service scripts, account and group names with numeric IDs and login shells, mounted filesystems, network interface addresses and flags, and TCP listening/UDP socket endpoints (ports and kernel address fields). Password hashes, credential fields, home-directory contents, process command lines, and environment variables are not collected. Collection is bounded to 256 accepted entries per list. Directory, mount, socket, and interface enumeration is capped at 4,096 examined entries per source. Text-source parsing examines at most 4,096 records per file. Records are read completely with a 1,023-byte payload limit; oversized or binary records are drained and skipped, including when a valid record follows them. The final record may end at EOF without a newline. Missing or unreadable inventory sources produce empty lists or zero/empty metadata rather than aborting the audit. Inventory is informational and is not itself a security verdict. SARIF output cannot include inventory; use JSON for combined reports.

## Usage

Run the executable from the repository:

```bash
sudo ./artifacts/slacksecchk
```

Or, after installation:

```bash
sudo slacksecchk
```

The program prints the result of each configured check. Output labels have the following meaning:

- **PASSED**: The check's configured condition was met.
- **FAILED**: The check reported a condition that needs review.
- **Notice/Error**: The check could not fully verify the condition or the required configuration was unavailable.

These labels describe the current implementation; they should not be interpreted as proof of overall system security or benchmark compliance.

## Checksums

The checksum manifest is generated from the current working tree. After running `make checksums`, verify it from the repository root with:

```bash
sha256sum -c Checksums.sha256
```

Regenerate the manifest after changing project files.

## Testing

Build and run the smoke tests with:

```bash
make test
```

The source is organized by audit domain: classic CIS/DISA/NSA checks remain in `rules.c`, while Slackware-specific checks are separated into focused `rules_*.c` modules. Shared parsing helpers live in `audit_utils.c`.

The fixture-based unit suite covers SSH host-key metadata policy (root ownership, regular-file requirement, owner-read access, and group/other permission rejection), structured finding validation, stable rule IDs, status counters, legacy result classification, ANSI-free evidence, curated remediation/reference metadata, active PAM module-path parsing, comment and near-match rejection, JSON and SARIF serialization, executable-file detection, exact mount-option matching, strict integer parsing, shadow password-field parsing, exact kernel-module matching, bounded configuration-line reading, exact bootloader directives, `hosts.deny` parsing, and shell-free process execution, plus exact key/value matching for generated configuration output. Process tests use real binaries and verify exit statuses, missing commands, literal shell metacharacters, output truncation, and timeout termination. Timeout tests use real sleeping processes and verify the timeout result for both execution and capture APIs. Configuration-value tests cover case-insensitive keys, whitespace, exact values, missing keys, and duplicate-key ambiguity. Tests follow Arrange-Act-Assert structure and use no mocks or external services. Overlong configuration records and command output are not treated as complete results. The smoke test sets `SLACKSECCHK_TEST_MODE=1` so recursive filesystem scans are skipped on the CI host.

## CI

GitHub Actions runs on pushes and pull requests targeting `main`. It lints the workflow, performs clean x86_64 builds and the complete test suite in Slackware 14.2 and 15.0 containers, and performs a clean x86 build and test run on Ubuntu with GCC multilib. Each job verifies that the executable reports the version from `VERSION.txt` and that its ELF class and machine match the selected architecture. The Slackware containers install GCC, GNU Make, binutils, Guile, Boehm GC, libffi, libmpc, GMP, MPFR, ISL, zlib, libunistring, glibc development headers, kernel headers, elfutils, and nghttp2 to satisfy the compiler and GNU Make runtime dependencies on these Slackware releases.

The security checks are Slackware-specific. The Ubuntu job validates the x86 build output and test execution; it does not imply that the audit rules support Ubuntu or other GNU/Linux distributions.

## Contributing

Contributions are welcome. Please create a feature branch, include tests for behavior changes, and open a pull request.

## License

This project is licensed under the GPL-3.0. See [LICENSE](LICENSE) for details.

## Contact

For questions or feedback, please use the [GitHub issues](https://github.com/Yousha/slacksecchk/issues) page.
