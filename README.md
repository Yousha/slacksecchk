# SlackSecChk

SlackSecChk is a C-based security-audit utility for Slackware Linux. It checks a selected set of system files and configuration settings against security-hardening recommendations.

[![Build and Test](https://github.com/Yousha/slacksecchk/actions/workflows/action.yml/badge.svg?branch=main)](https://github.com/Yousha/slacksecchk/actions/workflows/action.yml) [![Dependabot Updates](https://github.com/Yousha/slacksecchk/actions/workflows/dependabot/dependabot-updates/badge.svg?branch=main)](https://github.com/Yousha/slacksecchk/actions/workflows/dependabot/dependabot-updates) [![CodeQL](https://github.com/Yousha/slacksecchk/actions/workflows/github-code-scanning/codeql/badge.svg?branch=main)](https://github.com/Yousha/slacksecchk/actions/workflows/github-code-scanning/codeql)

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
- Audits user home and SSH directory permissions, legacy trust files, cron/at spool permissions, account aging and login shells, sensitive log ownership and modes, and firewall input policy against listening services.

## Requirements

- Slackware Linux
- GCC and GNU Make to build from source.
- Root privileges

## Screenshots

![SlackSecChk CLI screenshot captured on Slackware 15.0 x64](resources/images/screenshots/2.svg)

*Captured from a test-mode run of SlackSecChk 1.1.0.0 inside a Slackware 15.0 x64 environment.*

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
| `make test-sanitize` | Clean, rebuild, and run all tests with AddressSanitizer and UndefinedBehaviorSanitizer. |
| `make checksums` | Generate a fresh `Checksums.sha256` manifest for the working tree. |
| `sudo make install` | Install to `/usr/local/bin/slacksecchk` (requires root privileges). |
| `sudo make uninstall` | Remove the installed executable (requires root privileges). |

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

Automatic color detection also respects `NO_COLOR` and `TERM=dumb`. Unknown options print usage information and return exit code `2`.

### Default text interface

The default text mode prints a system-information header before the audit. It includes the hostname, Slackware release (read from `/etc/slackware-version`), kernel release, machine architecture, and local scan start time.

After the checks finish, the summary reports:

| Field | Meaning |
| --- | --- |
| Total checks | Number of structured findings collected. |
| Passed | `PASS` and informational (`INFO`) findings. |
| Warnings | Findings with `WARN` status. |
| Failures | Findings with `FAIL` status. |
| Skipped | Checks reported as not applicable. |
| Execution errors | Checks that could not complete because of an execution or verification error. |
| Audit duration | Elapsed scan time measured with a monotonic clock when available. |
| Final status | `FAILURE` if any check failed; otherwise `ERROR` if an execution error occurred; otherwise `WARNING` if warnings exist; otherwise `SUCCESS`. |

Text mode also writes a structured JSON report to `./slacksecchk-report.json` in the current working directory. The file is created with owner-only permissions (`0600`). Existing symlink and hard-link destinations are rejected. If the report cannot be written, the summary displays the JSON path as unavailable.

The explicit `--format=json` and `--format=sarif` modes remain machine-readable stdout output and do not use the text interface or its automatic report-file path.

The default text interface displays system information before the audit and a result summary afterward. It also writes `./slacksecchk-report.json` in the current working directory with owner-only permissions (`0600`). Existing symlink or hard-linked destinations are rejected. `--format=json` and `--format=sarif` continue to write their reports to standard output.

## Machine-readable output

Use \`--format=json\` to emit a single JSON summary document instead of terminal text:

\`\`\`bash
sudo slacksecchk --format=json
\`\`\`

## Remediation plans

Generate a manual remediation plan from failed findings that have curated, rule-specific guidance:

```bash
sudo slacksecchk --remediation-plan
```

## Additional security audits

The audit includes these checks in the normal run and in JSON/SARIF findings:

| Audit | Effort | Impact | Coverage |
| --- | --- | --- | --- |
| User home security | Low | High | Home ownership and modes, `.ssh` directory and file permissions, and `/etc/hosts.equiv`, `.rhosts`, `.netrc`, and `.forward` trust files. |
| Cron and `at` permissions | Low | High | Scheduler directories, cron/at spool files, and root-owned allow/deny controls. |
| Account aging and shell policy | Low–Medium | High | `login.defs` defaults, per-account shadow aging and expiry, allowed login shells, and additional UID 0 accounts. |
| Sensitive log permissions | Low | High | Ownership and permission limits for authentication, system, login, cron, and audit logs. |
| Firewall service exposure | Medium | High | Listening TCP/UDP sockets and default input policy in nftables or both IPv4 and IPv6 iptables rulesets. |

The firewall check requires a verifiable default DROP/REJECT input policy before reporting listeners as protected. If the socket inventory or firewall rules cannot be read, the result is reported as unverified rather than passed. Missing optional files and scheduler paths are treated as not installed; access and parsing errors remain unverified.

## System inventory

Collect a standalone system snapshot without running security checks:

```bash
sudo slacksecchk --inventory
```

Combine inventory with the normal structured audit report:

```bash
sudo slacksecchk --format=json --inventory
```

## Usage

Run the executable from the repository:

```bash
sudo ./artifacts/slacksecchk
```

Or, after installation:

```bash
sudo slacksecchk
```

The program prints the result of each registered check. Output labels have the following meaning:

- **PASSED**: The check's configured condition was met.
- **FAILED**: The check reported a condition that needs review.
- **Notice/Error**: The check could not fully verify the condition or the required configuration was unavailable.

```bash
sha256sum -c Checksums.sha256
```

Regenerate the manifest after changing project files.

## Testing

Build and run the smoke tests with:

```bash
make test
```

The security checks are Slackware-specific. The Ubuntu job validates the x86 build output and test execution; it does not imply that the audit rules support Ubuntu or other GNU/Linux distributions.

## Contributing

Contributions are welcome. Please create a feature branch, include tests for behavior changes, and open a pull request.

## License

This project is licensed under the GPL-3.0. See [LICENSE](LICENSE) for details.

## Contact

For questions or feedback, please use the [GitHub issues](https://github.com/Yousha/slacksecchk/issues) page.
